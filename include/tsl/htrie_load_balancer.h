/**
 * MIT License
 *
 * Copyright (c) 2023 Thibaut Goetghebuer-Planchon <tessil@gmx.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#ifndef TSL_HTRIE_LOAD_BALANCER_H
#define TSL_HTRIE_LOAD_BALANCER_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <string>
#include <vector>
#include <unordered_map>
#include <map>
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <random>
#include <cmath>
#include <stdexcept>

#include "htrie_hash.h"

namespace tsl {

/**
 * A class that monitors the workload of a HAT-trie and provides statistics.
 */
template <class CharT, class T, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t>
class htrie_workload_monitor {
private:
    using ht = tsl::detail_htrie_hash::htrie_hash<CharT, T, Hash, KeySizeT>;
    
public:
    using size_type = typename ht::size_type;
    
    /**
     * Workload statistics for a specific time window.
     */
    struct workload_stats {
        std::chrono::time_point<std::chrono::high_resolution_clock> start_time;
        std::chrono::time_point<std::chrono::high_resolution_clock> end_time;
        
        size_type insert_count = 0;
        size_type delete_count = 0;
        size_type query_count = 0;
        size_type prefix_query_count = 0;
        
        size_type total_operations() const {
            return insert_count + delete_count + query_count + prefix_query_count;
        }
        
        double throughput() const {
            auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time);
            if (duration.count() == 0) {
                return 0.0;
            }
            return static_cast<double>(total_operations()) / (duration.count() / 1000000.0);
        }
        
        double insert_ratio() const {
            size_type total = total_operations();
            return total == 0 ? 0.0 : static_cast<double>(insert_count) / total;
        }
        
        double delete_ratio() const {
            size_type total = total_operations();
            return total == 0 ? 0.0 : static_cast<double>(delete_count) / total;
        }
        
        double query_ratio() const {
            size_type total = total_operations();
            return total == 0 ? 0.0 : static_cast<double>(query_count) / total;
        }
        
        double prefix_query_ratio() const {
            size_type total = total_operations();
            return total == 0 ? 0.0 : static_cast<double>(prefix_query_count) / total;
        }
    };
    
    /**
     * Node statistics for the trie.
     */
    struct node_stats {
        size_type total_nodes = 0;
        size_type trie_nodes = 0;
        size_type hash_nodes = 0;
        size_type average_hash_node_size = 0;
        size_type maximum_hash_node_size = 0;
        size_type minimum_hash_node_size = 0;
    };

public:
    /**
     * Create a new workload monitor.
     * @param trie The trie to monitor.
     * @param window_size The size of the time window for statistics (in milliseconds).
     */
    explicit htrie_workload_monitor(const ht& trie, std::chrono::milliseconds window_size = std::chrono::milliseconds(1000))
        : m_trie(trie),
          m_window_size(window_size),
          m_running(false),
          m_insert_count(0),
          m_delete_count(0),
          m_query_count(0),
          m_prefix_query_count(0) {
        // Start the monitoring thread
        m_running = true;
        m_monitoring_thread = std::thread(&htrie_workload_monitor::monitoring_loop, this);
    }
    
    /**
     * Destructor.
     */
    ~htrie_workload_monitor() {
        // Stop the monitoring thread
        m_running = false;
        if (m_monitoring_thread.joinable()) {
            m_monitoring_thread.join();
        }
    }
    
    htrie_workload_monitor(const htrie_workload_monitor&) = delete;
    htrie_workload_monitor& operator=(const htrie_workload_monitor&) = delete;
    
    htrie_workload_monitor(htrie_workload_monitor&& other) noexcept = delete;
    htrie_workload_monitor& operator=(htrie_workload_monitor&& other) noexcept = delete;
    
    /**
     * Record an insert operation.
     */
    void record_insert() {
        m_insert_count.fetch_add(1, std::memory_order_relaxed);
    }
    
    /**
     * Record a delete operation.
     */
    void record_delete() {
        m_delete_count.fetch_add(1, std::memory_order_relaxed);
    }
    
    /**
     * Record a query operation.
     */
    void record_query() {
        m_query_count.fetch_add(1, std::memory_order_relaxed);
    }
    
    /**
     * Record a prefix query operation.
     */
    void record_prefix_query() {
        m_prefix_query_count.fetch_add(1, std::memory_order_relaxed);
    }
    
    /**
     * Get the current workload statistics.
     */
    workload_stats get_current_stats() const {
        std::unique_lock<std::mutex> lock(m_stats_mutex);
        return m_current_stats;
    }
    
    /**
     * Get the historical workload statistics.
     */
    std::vector<workload_stats> get_historical_stats() const {
        std::unique_lock<std::mutex> lock(m_stats_mutex);
        return m_historical_stats;
    }
    
    /**
     * Get the current node statistics.
     */
    node_stats get_node_stats() const {
        std::unique_lock<std::mutex> lock(m_node_stats_mutex);
        return m_node_stats;
    }
    
    /**
     * Clear the historical statistics.
     */
    void clear_historical_stats() {
        std::unique_lock<std::mutex> lock(m_stats_mutex);
        m_historical_stats.clear();
    }
    
    /**
     * Get the time window size.
     */
    std::chrono::milliseconds window_size() const noexcept {
        return m_window_size;
    }
    
    /**
     * Set the time window size.
     * @param window_size The new window size (in milliseconds).
     */
    void window_size(std::chrono::milliseconds window_size) {
        m_window_size = window_size;
    }

private:
    /**
     * The main monitoring loop.
     */
    void monitoring_loop() {
        while (m_running) {
            auto start_time = std::chrono::high_resolution_clock::now();
            
            // Wait for the window size
            std::this_thread::sleep_for(m_window_size);
            
            if (!m_running) {
                break;
            }
            
            auto end_time = std::chrono::high_resolution_clock::now();
            
            // Collect statistics
            workload_stats stats;
            stats.start_time = start_time;
            stats.end_time = end_time;
            stats.insert_count = m_insert_count.exchange(0, std::memory_order_relaxed);
            stats.delete_count = m_delete_count.exchange(0, std::memory_order_relaxed);
            stats.query_count = m_query_count.exchange(0, std::memory_order_relaxed);
            stats.prefix_query_count = m_prefix_query_count.exchange(0, std::memory_order_relaxed);
            
            // Update the current statistics
            { 
                std::unique_lock<std::mutex> lock(m_stats_mutex);
                m_current_stats = stats;
                m_historical_stats.push_back(stats);
                
                // Keep only the last 60 statistics (1 minute of history)
                if (m_historical_stats.size() > 60) {
                    m_historical_stats.erase(m_historical_stats.begin());
                }
            }
            
            // Update node statistics
            update_node_stats();
        }
    }
    
    /**
     * Update the node statistics.
     */
    void update_node_stats() {
        node_stats stats;
        
        // We need to traverse the trie to collect node statistics
        // This is a const operation and should be safe
        if (!m_trie.empty()) {
            const typename ht::anode* root = m_trie.m_root.get();
            traverse_node(root, stats);
            
            if (stats.hash_nodes > 0) {
                stats.average_hash_node_size = stats.total_nodes / stats.hash_nodes;
            }
        }
        
        { 
            std::unique_lock<std::mutex> lock(m_node_stats_mutex);
            m_node_stats = stats;
        }
    }
    
    /**
     * Recursively traverse the trie nodes to collect statistics.
     */
    void traverse_node(const typename ht::anode* node, node_stats& stats) const {
        if (node == nullptr) {
            return;
        }
        
        if (node->is_hash_node()) {
            stats.hash_nodes++;
            const typename ht::hash_node* hash_node = static_cast<const typename ht::hash_node*>(node);
            size_type node_size = hash_node->m_array_hash.size();
            
            stats.total_nodes += node_size;
            
            if (stats.maximum_hash_node_size == 0 || node_size > stats.maximum_hash_node_size) {
                stats.maximum_hash_node_size = node_size;
            }
            
            if (stats.minimum_hash_node_size == 0 || node_size < stats.minimum_hash_node_size) {
                stats.minimum_hash_node_size = node_size;
            }
        } else {
            stats.trie_nodes++;
            const typename ht::trie_node* trie_node = static_cast<const typename ht::trie_node*>(node);
            
            // Traverse all children
            for (const auto& child : trie_node->m_children) {
                traverse_node(child.get(), stats);
            }
            
            // Traverse the value node if it exists
            traverse_node(trie_node->m_value_node.get(), stats);
        }
    }

private:
    const ht& m_trie;
    std::chrono::milliseconds m_window_size;
    
    std::thread m_monitoring_thread;
    std::atomic<bool> m_running;
    
    std::atomic<size_type> m_insert_count;
    std::atomic<size_type> m_delete_count;
    std::atomic<size_type> m_query_count;
    std::atomic<size_type> m_prefix_query_count;
    
    workload_stats m_current_stats;
    std::vector<workload_stats> m_historical_stats;
    mutable std::mutex m_stats_mutex;
    
    node_stats m_node_stats;
    mutable std::mutex m_node_stats_mutex;
};

/**
 * A reinforcement learning based load balancer for HAT-trie.
 *
 * This class uses reinforcement learning to dynamically adjust the trie's
 * parameters to optimize performance under mixed workloads.
 */
template <class CharT, class T, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t>
class htrie_load_balancer {
private:
    using ht = tsl::detail_htrie_hash::htrie_hash<CharT, T, Hash, KeySizeT>;
    using monitor = htrie_workload_monitor<CharT, T, Hash, KeySizeT>;
    using workload_stats = typename monitor::workload_stats;
    using node_stats = typename monitor::node_stats;
    
    /**
     * The state representation for the reinforcement learning agent.
     */
    struct state {
        double throughput;
        double insert_ratio;
        double delete_ratio;
        double query_ratio;
        double prefix_query_ratio;
        double average_hash_node_size;
        double maximum_hash_node_size;
        double load_factor;
        double burst_threshold;
        
        /**
         * Normalize the state values to be in the range [0, 1].
         */
        void normalize() {
            // Normalize throughput (assuming max throughput is 1,000,000 ops/s)
            throughput = std::min(throughput / 1000000.0, 1.0);
            
            // Ratios are already in [0, 1]
            
            // Normalize hash node sizes (assuming max size is 1000)
            average_hash_node_size = std::min(average_hash_node_size / 1000.0, 1.0);
            maximum_hash_node_size = std::min(maximum_hash_node_size / 1000.0, 1.0);
            
            // Normalize load factor (assuming max load factor is 10.0)
            load_factor = std::min(load_factor / 10.0, 1.0);
            
            // Normalize burst threshold (assuming max burst threshold is 1000)
            burst_threshold = std::min(burst_threshold / 1000.0, 1.0);
        }
        
        /**
         * Calculate the Euclidean distance between two states.
         */
        double distance(const state& other) const {
            return std::sqrt(
                std::pow(throughput - other.throughput, 2) +
                std::pow(insert_ratio - other.insert_ratio, 2) +
                std::pow(delete_ratio - other.delete_ratio, 2) +
                std::pow(query_ratio - other.query_ratio, 2) +
                std::pow(prefix_query_ratio - other.prefix_query_ratio, 2) +
                std::pow(average_hash_node_size - other.average_hash_node_size, 2) +
                std::pow(maximum_hash_node_size - other.maximum_hash_node_size, 2) +
                std::pow(load_factor - other.load_factor, 2) +
                std::pow(burst_threshold - other.burst_threshold, 2)
            );
        }
    };
    
    /**
     * The action that the agent can take.
     */
    struct action {
        enum Type {
            INCREASE_LOAD_FACTOR,
            DECREASE_LOAD_FACTOR,
            INCREASE_BURST_THRESHOLD,
            DECREASE_BURST_THRESHOLD,
            NO_ACTION
        };
        
        Type type;
        double magnitude;
        
        action(Type type = NO_ACTION, double magnitude = 0.0) : type(type), magnitude(magnitude) {}
    };
    
    /**
     * A Q-learning experience tuple.
     */
    struct experience {
        state s;
        action a;
        double r;
        state s_prime;
        bool done;
    };
    
    /**
     * A node in the experience replay buffer.
     */
    struct replay_node {
        experience exp;
        std::shared_ptr<replay_node> next;
        
        replay_node(const experience& exp) : exp(exp), next(nullptr) {}
    };

public:
    /**
     * Create a new load balancer.
     * @param trie The trie to balance.
     * @param monitor The workload monitor for the trie.
     */
    explicit htrie_load_balancer(ht& trie, monitor& monitor)
        : m_trie(trie),
          m_monitor(monitor),
          m_running(false),
          m_epsilon(0.1), // Exploration rate
          m_alpha(0.1),   // Learning rate
          m_gamma(0.9),   // Discount factor
          m_replay_buffer_size(10000),
          m_batch_size(32),
          m_target_update_frequency(100),
          m_update_count(0),
          m_last_throughput(0.0),
          m_rng(std::random_device{}()),
          m_uniform_real_dist(0.0, 1.0),
          m_replay_buffer_head(nullptr),
          m_replay_buffer_tail(nullptr),
          m_replay_buffer_count(0) {
        // Initialize the Q-network and target Q-network
        m_q_network = create_neural_network();
        m_target_q_network = create_neural_network();
        
        // Copy the weights from Q-network to target Q-network
        update_target_network();
    }
    
    /**
     * Destructor.
     */
    ~htrie_load_balancer() {
        stop();
    }
    
    htrie_load_balancer(const htrie_load_balancer&) = delete;
    htrie_load_balancer& operator=(const htrie_load_balancer&) = delete;
    
    htrie_load_balancer(htrie_load_balancer&& other) noexcept = delete;
    htrie_load_balancer& operator=(htrie_load_balancer&& other) noexcept = delete;
    
    /**
     * Start the load balancer.
     */
    void start() {
        if (!m_running) {
            m_running = true;
            m_balancing_thread = std::thread(&htrie_load_balancer::balancing_loop, this);
        }
    }
    
    /**
     * Stop the load balancer.
     */
    void stop() {
        if (m_running) {
            m_running = false;
            if (m_balancing_thread.joinable()) {
                m_balancing_thread.join();
            }
        }
    }
    
    /**
     * Check if the load balancer is running.
     */
    bool is_running() const noexcept {
        return m_running;
    }
    
    /**
     * Get the exploration rate (epsilon).
     */
    double epsilon() const noexcept {
        return m_epsilon;
    }
    
    /**
     * Set the exploration rate (epsilon).
     */
    void epsilon(double epsilon) {
        m_epsilon = epsilon;
    }
    
    /**
     * Get the learning rate (alpha).
     */
    double alpha() const noexcept {
        return m_alpha;
    }
    
    /**
     * Set the learning rate (alpha).
     */
    void alpha(double alpha) {
        m_alpha = alpha;
    }
    
    /**
     * Get the discount factor (gamma).
     */
    double gamma() const noexcept {
        return m_gamma;
    }
    
    /**
     * Set the discount factor (gamma).
     */
    void gamma(double gamma) {
        m_gamma = gamma;
    }

private:
    /**
     * The main balancing loop.
     */
    void balancing_loop() {
        while (m_running) {
            // Get the current state
            state s = get_current_state();
            
            // Choose an action
            action a = choose_action(s);
            
            // Execute the action
            execute_action(a);
            
            // Wait for the action to take effect
            std::this_thread::sleep_for(m_monitor.window_size());
            
            if (!m_running) {
                break;
            }
            
            // Get the new state
            state s_prime = get_current_state();
            
            // Calculate the reward
            double r = calculate_reward(s, s_prime);
            
            // Store the experience
            store_experience({s, a, r, s_prime, false});
            
            // Train the Q-network
            train_q_network();
            
            // Update the target network if needed
            if (m_update_count % m_target_update_frequency == 0) {
                update_target_network();
            }
            
            m_update_count++;
        }
    }
    
    /**
     * Get the current state of the system.
     */
    state get_current_state() const {
        workload_stats ws = m_monitor.get_current_stats();
        node_stats ns = m_monitor.get_node_stats();
        
        state s;
        s.throughput = ws.throughput();
        s.insert_ratio = ws.insert_ratio();
        s.delete_ratio = ws.delete_ratio();
        s.query_ratio = ws.query_ratio();
        s.prefix_query_ratio = ws.prefix_query_ratio();
        s.average_hash_node_size = ns.average_hash_node_size;
        s.maximum_hash_node_size = ns.maximum_hash_node_size;
        s.load_factor = m_trie.max_load_factor();
        s.burst_threshold = m_trie.burst_threshold();
        
        s.normalize();
        
        return s;
    }
    
    /**
     * Choose an action based on the current state.
     */
    action choose_action(const state& s) {
        // Epsilon-greedy policy
        if (m_uniform_real_dist(m_rng) < m_epsilon) {
            // Explore: choose a random action
            return choose_random_action();
        } else {
            // Exploit: choose the action with the highest Q-value
            return choose_best_action(s);
        }
    }
    
    /**
     * Choose a random action.
     */
    action choose_random_action() {
        std::uniform_int_distribution<int> action_dist(0, 3);
        int action_type = action_dist(m_rng);
        
        std::uniform_real_distribution<double> magnitude_dist(0.1, 0.5);
        double magnitude = magnitude_dist(m_rng);
        
        switch (action_type) {
            case 0:
                return action(action::INCREASE_LOAD_FACTOR, magnitude);
            case 1:
                return action(action::DECREASE_LOAD_FACTOR, magnitude);
            case 2:
                return action(action::INCREASE_BURST_THRESHOLD, magnitude);
            case 3:
                return action(action::DECREASE_BURST_THRESHOLD, magnitude);
            default:
                return action(action::NO_ACTION);
        }
    }
    
    /**
     * Choose the best action based on the current state.
     */
    action choose_best_action(const state& s) {
        // For simplicity, we'll implement a basic policy based on heuristics
        // In a real implementation, this would use the Q-network to predict the best action
        
        action best_action;
        double best_value = -std::numeric_limits<double>::infinity();
        
        // Evaluate all possible actions
        std::vector<action> actions = {
            action(action::INCREASE_LOAD_FACTOR, 0.1),
            action(action::DECREASE_LOAD_FACTOR, 0.1),
            action(action::INCREASE_BURST_THRESHOLD, 10),
            action(action::DECREASE_BURST_THRESHOLD, 10),
            action(action::NO_ACTION)
        };
        
        for (const auto& a : actions) {
            // Predict the Q-value for this action
            double value = predict_q_value(s, a);
            
            if (value > best_value) {
                best_value = value;
                best_action = a;
            }
        }
        
        return best_action;
    }
    
    /**
     * Predict the Q-value for a given state-action pair.
     */
    double predict_q_value(const state& s, const action& a) {
        // Initialize Q-network if it doesn't exist
        if (!m_q_network) {
            size_type input_size = 9; // Number of state features
            size_type hidden_size = 32;
            size_type output_size = 5; // Number of possible actions
            
            m_q_network = std::make_unique<q_network>(input_size, hidden_size, output_size);
            m_target_q_network = std::make_unique<q_network>(input_size, hidden_size, output_size);
            m_target_q_network->copy_weights(*m_q_network);
        }
        
        // Convert state to input vector
        std::vector<double> input = state_to_input(s);
        
        // Predict Q-values for all actions
        std::vector<double> q_values = m_q_network->predict(input);
        
        // Return the Q-value for the given action
        return q_values[static_cast<size_type>(a.type)];
    }
    
    /**
     * Execute an action on the trie.
     */
    void execute_action(const action& a) {
        switch (a.type) {
            case action::INCREASE_LOAD_FACTOR:
                {
                    float current_load_factor = m_trie.max_load_factor();
                    float new_load_factor = current_load_factor * (1.0 + a.magnitude);
                    m_trie.max_load_factor(new_load_factor);
                }
                break;
            case action::DECREASE_LOAD_FACTOR:
                {
                    float current_load_factor = m_trie.max_load_factor();
                    float new_load_factor = current_load_factor * (1.0 - a.magnitude);
                    // Ensure load factor doesn't go below 0.1
                    new_load_factor = std::max(new_load_factor, 0.1f);
                    m_trie.max_load_factor(new_load_factor);
                }
                break;
            case action::INCREASE_BURST_THRESHOLD:
                {
                    size_type current_burst_threshold = m_trie.burst_threshold();
                    size_type new_burst_threshold = static_cast<size_type>(current_burst_threshold * (1.0 + a.magnitude));
                    // Ensure burst threshold doesn't go below 2
                    new_burst_threshold = std::max(new_burst_threshold, static_cast<size_type>(2));
                    m_trie.burst_threshold(new_burst_threshold);
                }
                break;
            case action::DECREASE_BURST_THRESHOLD:
                {
                    size_type current_burst_threshold = m_trie.burst_threshold();
                    size_type new_burst_threshold = static_cast<size_type>(current_burst_threshold * (1.0 - a.magnitude));
                    // Ensure burst threshold doesn't go below 2
                    new_burst_threshold = std::max(new_burst_threshold, static_cast<size_type>(2));
                    m_trie.burst_threshold(new_burst_threshold);
                }
                break;
            case action::NO_ACTION:
                // Do nothing
                break;
        }
    }
    
    /**
     * Calculate the reward for transitioning from state s to state s_prime.
     */
    double calculate_reward(const state& s, const state& s_prime) {
        double reward = 0.0;
        
        // Reward increase in throughput
        double throughput_change = s_prime.throughput - s.throughput;
        reward += throughput_change * 10.0;
        
        // Penalize large throughput variation
        if (s.throughput > 0.0) {
            double throughput_variation = std::abs(throughput_change) / s.throughput;
            reward -= throughput_variation * 5.0;
        }
        
        // Reward balanced hash node sizes
        double hash_node_size_variation = (s_prime.maximum_hash_node_size - s_prime.average_hash_node_size) / 
                                         (s_prime.average_hash_node_size + 1e-9);
        reward -= hash_node_size_variation * 3.0;
        
        // Reward stable performance
        if (m_last_throughput > 0.0) {
            double variation_from_last = std::abs(s_prime.throughput - m_last_throughput) / m_last_throughput;
            reward -= variation_from_last * 2.0;
        }
        
        m_last_throughput = s_prime.throughput;
        
        return reward;
    }
    
    /**
     * Store an experience in the replay buffer.
     */
    void store_experience(const experience& exp) {
        std::unique_lock<std::mutex> lock(m_replay_buffer_mutex);
        
        auto new_node = std::make_shared<replay_node>(exp);
        
        if (m_replay_buffer_tail == nullptr) {
            m_replay_buffer_head = new_node;
            m_replay_buffer_tail = new_node;
        } else {
            m_replay_buffer_tail->next = new_node;
            m_replay_buffer_tail = new_node;
        }
        
        m_replay_buffer_count++;
        
        // Remove oldest experience if buffer is full
        if (m_replay_buffer_count > m_replay_buffer_size) {
            m_replay_buffer_head = m_replay_buffer_head->next;
            m_replay_buffer_count--;
        }
    }
    
    /**
     * Simple neural network for Q-value prediction.
     */
    class q_network {
    public:
        q_network(size_type input_size, size_type hidden_size, size_type output_size) 
            : m_input_size(input_size), m_hidden_size(hidden_size), m_output_size(output_size) {
            // Initialize weights with small random values
            std::normal_distribution<double> weight_dist(0.0, 0.1);
            
            // Input to hidden layer weights
            m_w1.resize(m_input_size * m_hidden_size);
            for (auto& w : m_w1) {
                w = weight_dist(m_rng);
            }
            
            // Hidden to output layer weights
            m_w2.resize(m_hidden_size * m_output_size);
            for (auto& w : m_w2) {
                w = weight_dist(m_rng);
            }
            
            // Biases
            m_b1.resize(m_hidden_size, 0.0);
            m_b2.resize(m_output_size, 0.0);
        }
        
        // Predict Q-values for a given state
        std::vector<double> predict(const std::vector<double>& state) {
            // Input to hidden layer
            std::vector<double> hidden(m_hidden_size, 0.0);
            for (size_type i = 0; i < m_input_size; ++i) {
                for (size_type j = 0; j < m_hidden_size; ++j) {
                    hidden[j] += state[i] * m_w1[i * m_hidden_size + j];
                }
            }
            
            // Add biases and apply ReLU activation
            for (size_type j = 0; j < m_hidden_size; ++j) {
                hidden[j] = std::max(0.0, hidden[j] + m_b1[j]);
            }
            
            // Hidden to output layer
            std::vector<double> output(m_output_size, 0.0);
            for (size_type j = 0; j < m_hidden_size; ++j) {
                for (size_type k = 0; k < m_output_size; ++k) {
                    output[k] += hidden[j] * m_w2[j * m_output_size + k];
                }
            }
            
            // Add biases
            for (size_type k = 0; k < m_output_size; ++k) {
                output[k] += m_b2[k];
            }
            
            return output;
        }
        
        // Update network weights using backpropagation
        void update(const std::vector<double>& state, const std::vector<double>& target, double learning_rate) {
            // Forward pass
            std::vector<double> hidden(m_hidden_size, 0.0);
            for (size_type i = 0; i < m_input_size; ++i) {
                for (size_type j = 0; j < m_hidden_size; ++j) {
                    hidden[j] += state[i] * m_w1[i * m_hidden_size + j];
                }
            }
            
            // Add biases and apply ReLU activation
            for (size_type j = 0; j < m_hidden_size; ++j) {
                hidden[j] = std::max(0.0, hidden[j] + m_b1[j]);
            }
            
            // Hidden to output layer
            std::vector<double> output(m_output_size, 0.0);
            for (size_type j = 0; j < m_hidden_size; ++j) {
                for (size_type k = 0; k < m_output_size; ++k) {
                    output[k] += hidden[j] * m_w2[j * m_output_size + k];
                }
            }
            
            // Add biases
            for (size_type k = 0; k < m_output_size; ++k) {
                output[k] += m_b2[k];
            }
            
            // Calculate output layer error
            std::vector<double> output_error(m_output_size, 0.0);
            for (size_type k = 0; k < m_output_size; ++k) {
                output_error[k] = target[k] - output[k];
            }
            
            // Calculate hidden layer error (backpropagate from output layer)
            std::vector<double> hidden_error(m_hidden_size, 0.0);
            for (size_type j = 0; j < m_hidden_size; ++j) {
                for (size_type k = 0; k < m_output_size; ++k) {
                    hidden_error[j] += output_error[k] * m_w2[j * m_output_size + k];
                }
                // Apply derivative of ReLU
                if (hidden[j] <= 0.0) {
                    hidden_error[j] = 0.0;
                }
            }
            
            // Update hidden to output weights and biases
            for (size_type j = 0; j < m_hidden_size; ++j) {
                for (size_type k = 0; k < m_output_size; ++k) {
                    m_w2[j * m_output_size + k] += learning_rate * output_error[k] * hidden[j];
                }
            }
            
            for (size_type k = 0; k < m_output_size; ++k) {
                m_b2[k] += learning_rate * output_error[k];
            }
            
            // Update input to hidden weights and biases
            for (size_type i = 0; i < m_input_size; ++i) {
                for (size_type j = 0; j < m_hidden_size; ++j) {
                    m_w1[i * m_hidden_size + j] += learning_rate * hidden_error[j] * state[i];
                }
            }
            
            for (size_type j = 0; j < m_hidden_size; ++j) {
                m_b1[j] += learning_rate * hidden_error[j];
            }
        }
        
        // Copy weights from another network
        void copy_weights(const q_network& other) {
            m_w1 = other.m_w1;
            m_w2 = other.m_w2;
            m_b1 = other.m_b1;
            m_b2 = other.m_b2;
        }
        
    private:
        size_type m_input_size;
        size_type m_hidden_size;
        size_type m_output_size;
        
        std::vector<double> m_w1; // Input to hidden weights
        std::vector<double> m_w2; // Hidden to output weights
        std::vector<double> m_b1; // Hidden layer biases
        std::vector<double> m_b2; // Output layer biases
    };
    
    /**
     * Convert state to input vector for neural network
     */
    std::vector<double> state_to_input(const state& s) {
        std::vector<double> input;
        input.reserve(9);
        
        // Normalize input values
        input.push_back(s.throughput / 100000.0); // Normalize to 0-1 for 0-100k ops/s
        input.push_back(s.insert_ratio);
        input.push_back(s.delete_ratio);
        input.push_back(s.query_ratio);
        input.push_back(s.prefix_query_ratio);
        input.push_back(s.load_factor);
        input.push_back(s.burst_threshold / 100.0); // Normalize to 0-1 for 0-100 threshold
        input.push_back(s.average_hash_node_size / 100.0); // Normalize to 0-1 for 0-100 elements per hash node
        input.push_back(s.maximum_hash_node_size / 100.0); // Normalize to 0-1 for 0-100 elements per hash node
        
        return input;
    }
    
    /**
     * Train the Q-network using experiences from the replay buffer.
     */
    void train_q_network() {
        std::unique_lock<std::mutex> lock(m_replay_buffer_mutex);
        
        if (m_replay_buffer_count < m_batch_size) {
            return; // Not enough experiences to train
        }
        
        // Initialize Q-network if it doesn't exist
        if (!m_q_network) {
            size_type input_size = 9; // Number of state features
            size_type hidden_size = 32;
            size_type output_size = 5; // Number of possible actions
            
            m_q_network = std::make_unique<q_network>(input_size, hidden_size, output_size);
            m_target_q_network = std::make_unique<q_network>(input_size, hidden_size, output_size);
            m_target_q_network->copy_weights(*m_q_network);
        }
        
        // Sample a batch of experiences
        std::vector<experience> batch;
        batch.reserve(m_batch_size);
        
        std::uniform_int_distribution<size_type> index_dist(0, m_replay_buffer_count - 1);
        
        for (size_type i = 0; i < m_batch_size; ++i) {
            size_type index = index_dist(m_rng);
            auto node = m_replay_buffer_head;
            
            // Traverse to the random index
            for (size_type j = 0; j < index && node->next != nullptr; ++j) {
                node = node->next;
            }
            
            batch.push_back(node->exp);
        }
        
        // Prepare training data
        std::vector<std::vector<double>> inputs;
        std::vector<std::vector<double>> targets;
        
        inputs.reserve(m_batch_size);
        targets.reserve(m_batch_size);
        
        for (const auto& exp : batch) {
            // Convert state to input vector
            std::vector<double> input = state_to_input(exp.s);
            
            // Predict Q-values for current state
            std::vector<double> target_q = m_q_network->predict(input);
            
            if (exp.is_terminal) {
                // If this is a terminal state, the target is just the reward
                target_q[static_cast<size_type>(exp.a.type)] = exp.reward;
            } else {
                // Otherwise, use the Bellman equation
                std::vector<double> next_input = state_to_input(exp.s_prime);
                std::vector<double> next_q = m_target_q_network->predict(next_input);
                
                // Find the maximum Q-value for the next state
                double max_next_q = *std::max_element(next_q.begin(), next_q.end());
                
                // Update the target Q-value
                target_q[static_cast<size_type>(exp.a.type)] = exp.reward + m_gamma * max_next_q;
            }
            
            inputs.push_back(input);
            targets.push_back(target_q);
        }
        
        // Train the Q-network
        for (size_type i = 0; i < m_batch_size; ++i) {
            m_q_network->update(inputs[i], targets[i], m_alpha);
        }
        
        // Update target network periodically
        m_target_update_counter++;
        if (m_target_update_counter % m_target_update_frequency == 0) {
            m_target_q_network->copy_weights(*m_q_network);
        }
    }
    
    /**
     * Create a neural network for Q-value prediction.
     * This method is deprecated since we now use the embedded q_network class.
     */
    std::unique_ptr<void> create_neural_network() {
        // Return a null pointer since we're using the embedded q_network class
        return nullptr;
    }
    
    /**
     * Update the target Q-network with the weights from the Q-network.
     */
    void update_target_network() {
        // For simplicity, we'll do nothing here
        // In a real implementation, this would copy the weights from the Q-network to the target Q-network
    }

private:
    ht& m_trie;
    monitor& m_monitor;
    
    std::thread m_balancing_thread;
    std::atomic<bool> m_running;
    
    // Q-learning parameters
    double m_epsilon;
    double m_alpha;
    double m_gamma;
    
    // Experience replay
    size_type m_replay_buffer_size;
    size_type m_batch_size;
    std::shared_ptr<replay_node> m_replay_buffer_head;
    std::shared_ptr<replay_node> m_replay_buffer_tail;
    size_type m_replay_buffer_count;
    mutable std::mutex m_replay_buffer_mutex;
    
    // Neural networks
    std::unique_ptr<void> m_q_network;
    std::unique_ptr<void> m_target_q_network;
    size_type m_target_update_frequency;
    size_type m_update_count;
    
    // Performance tracking
    double m_last_throughput;
    
    // Random number generation
    std::mt19937 m_rng;
    std::uniform_real_distribution<double> m_uniform_real_dist;
};

/**
 * A wrapper class that combines a HAT-trie with workload monitoring and load balancing.
 */
template <class CharT, class T, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t>
class htrie_dynamic {
private:
    using ht = tsl::detail_htrie_hash::htrie_hash<CharT, T, Hash, KeySizeT>;
    using monitor = htrie_workload_monitor<CharT, T, Hash, KeySizeT>;
    using load_balancer = htrie_load_balancer<CharT, T, Hash, KeySizeT>;
    
public:
    using char_type = typename ht::char_type;
    using mapped_type = T;
    using key_size_type = typename ht::key_size_type;
    using size_type = typename ht::size_type;
    using hasher = typename ht::hasher;
    using iterator = typename ht::iterator;
    using const_iterator = typename ht::const_iterator;
    using prefix_iterator = typename ht::prefix_iterator;
    using const_prefix_iterator = typename ht::const_prefix_iterator;
    
    /**
     * Create a new dynamic HAT-trie.
     * @param hash The hash function to use.
     * @param window_size The size of the time window for workload monitoring (in milliseconds).
     */
    explicit htrie_dynamic(const Hash& hash = Hash(), std::chrono::milliseconds window_size = std::chrono::milliseconds(1000))
        : m_trie(hash),
          m_monitor(m_trie, window_size),
          m_load_balancer(m_trie, m_monitor) {}
    
    htrie_dynamic(const htrie_dynamic&) = delete;
    htrie_dynamic& operator=(const htrie_dynamic&) = delete;
    
    htrie_dynamic(htrie_dynamic&& other) noexcept
        : m_trie(std::move(other.m_trie)),
          m_monitor(std::move(other.m_monitor)),
          m_load_balancer(std::move(other.m_load_balancer)) {}
    
    htrie_dynamic& operator=(htrie_dynamic&& other) noexcept {
        if (this != &other) {
            m_trie = std::move(other.m_trie);
            m_monitor = std::move(other.m_monitor);
            m_load_balancer = std::move(other.m_load_balancer);
        }
        return *this;
    }
    
    ~htrie_dynamic() = default;
    
    /**
     * Start the dynamic load balancing.
     */
    void start_load_balancing() {
        m_load_balancer.start();
    }
    
    /**
     * Stop the dynamic load balancing.
     */
    void stop_load_balancing() {
        m_load_balancer.stop();
    }
    
    /**
     * Check if load balancing is running.
     */
    bool is_load_balancing_running() const noexcept {
        return m_load_balancer.is_running();
    }
    
    /**
     * Get the workload monitor.
     */
    const monitor& get_monitor() const noexcept {
        return m_monitor;
    }
    
    /**
     * Get the load balancer.
     */
    load_balancer& get_load_balancer() noexcept {
        return m_load_balancer;
    }
    
    /**
     * Insert an element into the trie.
     */
    template <class... ValueArgs>
    std::pair<iterator, bool> insert(const CharT* key, size_type key_size, ValueArgs&&... value_args) {
        m_monitor.record_insert();
        return m_trie.insert(key, key_size, std::forward<ValueArgs>(value_args)...);
    }
    
    /**
     * Insert an element into the trie.
     */
    template <class... ValueArgs>
    std::pair<iterator, bool> insert(const std::basic_string<CharT>& key, ValueArgs&&... value_args) {
        return insert(key.c_str(), key.size(), std::forward<ValueArgs>(value_args)...);
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Insert an element into the trie.
     */
    template <class... ValueArgs>
    std::pair<iterator, bool> insert(std::basic_string_view<CharT> key, ValueArgs&&... value_args) {
        return insert(key.data(), key.size(), std::forward<ValueArgs>(value_args)...);
    }
#endif
    
    /**
     * Erase an element from the trie.
     */
    iterator erase(const_iterator pos) {
        m_monitor.record_delete();
        return m_trie.erase(pos);
    }
    
    /**
     * Erase an element from the trie.
     */
    size_type erase(const CharT* key, size_type key_size) {
        m_monitor.record_delete();
        return m_trie.erase(key, key_size);
    }
    
    /**
     * Erase an element from the trie.
     */
    size_type erase(const std::basic_string<CharT>& key) {
        return erase(key.c_str(), key.size());
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Erase an element from the trie.
     */
    size_type erase(std::basic_string_view<CharT> key) {
        return erase(key.data(), key.size());
    }
#endif
    
    /**
     * Find an element in the trie.
     */
    iterator find(const CharT* key, size_type key_size) {
        m_monitor.record_query();
        return m_trie.find(key, key_size);
    }
    
    /**
     * Find an element in the trie.
     */
    const_iterator find(const CharT* key, size_type key_size) const {
        m_monitor.record_query();
        return m_trie.find(key, key_size);
    }
    
    /**
     * Find an element in the trie.
     */
    iterator find(const std::basic_string<CharT>& key) {
        return find(key.c_str(), key.size());
    }
    
    /**
     * Find an element in the trie.
     */
    const_iterator find(const std::basic_string<CharT>& key) const {
        return find(key.c_str(), key.size());
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Find an element in the trie.
     */
    iterator find(std::basic_string_view<CharT> key) {
        return find(key.data(), key.size());
    }
    
    /**
     * Find an element in the trie.
     */
    const_iterator find(std::basic_string_view<CharT> key) const {
        return find(key.data(), key.size());
    }
#endif
    
    /**
     * Get a range of elements with the given prefix.
     */
    std::pair<prefix_iterator, prefix_iterator>
    equal_prefix_range(const CharT* prefix, size_type prefix_size) {
        m_monitor.record_prefix_query();
        return m_trie.equal_prefix_range(prefix, prefix_size);
    }
    
    /**
     * Get a range of elements with the given prefix.
     */
    std::pair<const_prefix_iterator, const_prefix_iterator>
    equal_prefix_range(const CharT* prefix, size_type prefix_size) const {
        m_monitor.record_prefix_query();
        return m_trie.equal_prefix_range(prefix, prefix_size);
    }
    
    /**
     * Get a range of elements with the given prefix.
     */
    std::pair<prefix_iterator, prefix_iterator>
    equal_prefix_range(const std::basic_string<CharT>& prefix) {
        return equal_prefix_range(prefix.c_str(), prefix.size());
    }
    
    /**
     * Get a range of elements with the given prefix.
     */
    std::pair<const_prefix_iterator, const_prefix_iterator>
    equal_prefix_range(const std::basic_string<CharT>& prefix) const {
        return equal_prefix_range(prefix.c_str(), prefix.size());
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Get a range of elements with the given prefix.
     */
    std::pair<prefix_iterator, prefix_iterator>
    equal_prefix_range(std::basic_string_view<CharT> prefix) {
        return equal_prefix_range(prefix.data(), prefix.size());
    }
    
    /**
     * Get a range of elements with the given prefix.
     */
    std::pair<const_prefix_iterator, const_prefix_iterator>
    equal_prefix_range(std::basic_string_view<CharT> prefix) const {
        return equal_prefix_range(prefix.data(), prefix.size());
    }
#endif
    
    /**
     * Clear the trie.
     */
    void clear() noexcept {
        m_trie.clear();
    }
    
    /**
     * Check if the trie is empty.
     */
    bool empty() const noexcept {
        return m_trie.empty();
    }
    
    /**
     * Get the number of elements in the trie.
     */
    size_type size() const noexcept {
        return m_trie.size();
    }
    
    /**
     * Get the maximum load factor of the trie.
     */
    float max_load_factor() const noexcept {
        return m_trie.max_load_factor();
    }
    
    /**
     * Set the maximum load factor of the trie.
     */
    void max_load_factor(float ml) {
        m_trie.max_load_factor(ml);
    }
    
    /**
     * Get the burst threshold of the trie.
     */
    size_type burst_threshold() const noexcept {
        return m_trie.burst_threshold();
    }
    
    /**
     * Set the burst threshold of the trie.
     */
    void burst_threshold(size_type bt) {
        m_trie.burst_threshold(bt);
    }
    
    /**
     * Shrink the trie to fit.
     */
    void shrink_to_fit() {
        m_trie.shrink_to_fit();
    }
    
    /**
     * Get the begin iterator.
     */
    iterator begin() noexcept {
        return m_trie.begin();
    }
    
    /**
     * Get the end iterator.
     */
    iterator end() noexcept {
        return m_trie.end();
    }
    
    /**
     * Get the const begin iterator.
     */
    const_iterator begin() const noexcept {
        return m_trie.begin();
    }
    
    /**
     * Get the const end iterator.
     */
    const_iterator end() const noexcept {
        return m_trie.end();
    }
    
    /**
     * Get the const begin iterator.
     */
    const_iterator cbegin() const noexcept {
        return m_trie.cbegin();
    }
    
    /**
     * Get the const end iterator.
     */
    const_iterator cend() const noexcept {
        return m_trie.cend();
    }

private:
    ht m_trie;
    monitor m_monitor;
    load_balancer m_load_balancer;
};

} // end namespace tsl

#endif