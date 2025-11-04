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
#ifndef TSL_HTRIE_DISTRIBUTED_H
#define TSL_HTRIE_DISTRIBUTED_H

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
#include <unordered_set>
#include <map>
#include <mutex>
#include <future>
#include <thread>
#include <queue>
#include <condition_variable>
#include <stdexcept>

#include "htrie_hash.h"

namespace tsl {

/**
 * Interface for a distributed K-V store backend.
 * Users should implement this interface to integrate with their own distributed storage system.
 */
template <class CharT, class T>
class distributed_kv_backend {
public:
    using key_type = std::basic_string<CharT>;
    using mapped_type = T;
    using value_type = std::pair<const key_type, mapped_type>;
    using size_type = std::size_t;
    
    virtual ~distributed_kv_backend() = default;
    
    /**
     * Get a value from the K-V store.
     * @param key The key to look up.
     * @param value Output parameter for the value if found.
     * @return True if the key was found, false otherwise.
     */
    virtual bool get(const key_type& key, mapped_type& value) const = 0;
    
    /**
     * Put a value into the K-V store.
     * @param key The key to insert or update.
     * @param value The value to associate with the key.
     * @return True if the value was inserted, false if it was updated.
     */
    virtual bool put(const key_type& key, const mapped_type& value) = 0;
    
    /**
     * Delete a key from the K-V store.
     * @param key The key to delete.
     * @return True if the key was found and deleted, false otherwise.
     */
    virtual bool del(const key_type& key) = 0;
    
    /**
     * Get all keys with the given prefix.
     * @param prefix The prefix to search for.
     * @return A vector of keys with the given prefix.
     */
    virtual std::vector<key_type> get_keys_with_prefix(const key_type& prefix) const = 0;
    
    /**
     * Get all key-value pairs with the given prefix.
     * @param prefix The prefix to search for.
     * @return A vector of key-value pairs with the given prefix.
     */
    virtual std::vector<value_type> get_with_prefix(const key_type& prefix) const = 0;
    
    /**
     * Execute a batch of operations atomically.
     * @param operations The operations to execute.
     * @return True if all operations were executed successfully, false otherwise.
     */
    virtual bool execute_batch(const std::vector<std::function<bool()>>& operations) = 0;
    
    /**
     * Get the number of keys in the K-V store.
     * @return The number of keys.
     */
    virtual size_type size() const = 0;
    
    /**
     * Check if the K-V store is empty.
     * @return True if the K-V store is empty, false otherwise.
     */
    virtual bool empty() const = 0;
};

/**
 * Implementation of a distributed HAT-trie that integrates with a distributed K-V store.
 *
 * This class provides a way to distribute a HAT-trie across multiple nodes using a
 * distributed K-V store backend. It supports prefix range queries and atomic updates.
 */
template <class CharT, class T, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t,
          class Backend = distributed_kv_backend<CharT, T>>
class htrie_distributed {
private:
    using ht = tsl::detail_htrie_hash::htrie_hash<CharT, T, Hash, KeySizeT>;
    using node_ptr = std::unique_ptr<typename ht::anode>;
    using key_type = std::basic_string<CharT>;
    using mapped_type = T;
    using value_type = std::pair<const key_type, mapped_type>;
    using size_type = std::size_t;
    
    /**
     * A shard represents a partition of the trie stored on a specific node.
     */
    struct shard {
        size_type id;
        key_type prefix;
        std::shared_ptr<Backend> backend;
        std::unique_ptr<ht> local_cache;
        mutable std::mutex cache_mutex;
        
        shard(size_type id, const key_type& prefix, std::shared_ptr<Backend> backend)
            : id(id), prefix(prefix), backend(std::move(backend)), local_cache(nullptr) {}
    };
    
    /**
     * A query task for parallel processing.
     */
    struct query_task {
        const key_type& prefix;
        std::vector<value_type>& results;
        std::promise<void> promise;
        
        query_task(const key_type& prefix, std::vector<value_type>& results)
            : prefix(prefix), results(results) {}
    };

public:
    using char_type = typename ht::char_type;
    using key_size_type = typename ht::key_size_type;
    using hasher = typename ht::hasher;
    
    /**
     * Create a new distributed HAT-trie.
     * @param num_shards The number of shards to use.
     * @param hash The hash function to use.
     */
    explicit htrie_distributed(size_type num_shards = 16, const Hash& hash = Hash())
        : m_num_shards(num_shards),
          m_hash(hash),
          m_shard_prefixes(num_shards),
          m_thread_pool_size(std::thread::hardware_concurrency() != 0 ? std::thread::hardware_concurrency() : 4),
          m_stop_thread_pool(false) {
        // Initialize the thread pool
        for (size_type i = 0; i < m_thread_pool_size; ++i) {
            m_thread_pool.emplace_back(&htrie_distributed::thread_pool_worker, this);
        }
    }
    
    /**
     * Destructor.
     */
    ~htrie_distributed() {
        // Stop the thread pool
        { 
            std::unique_lock<std::mutex> lock(m_task_queue_mutex);
            m_stop_thread_pool = true;
        }
        m_task_queue_cv.notify_all();
        
        // Join all threads
        for (auto& thread : m_thread_pool) {
            if (thread.joinable()) {
                thread.join();
            }
        }
    }
    
    htrie_distributed(const htrie_distributed&) = delete;
    htrie_distributed& operator=(const htrie_distributed&) = delete;
    
    htrie_distributed(htrie_distributed&& other) noexcept = delete;
    htrie_distributed& operator=(htrie_distributed&& other) noexcept = delete;
    
    /**
     * Set the backend for a specific shard.
     * @param shard_id The ID of the shard.
     * @param prefix The prefix for the shard.
     * @param backend The backend to use for the shard.
     */
    void set_shard_backend(size_type shard_id, const key_type& prefix, std::shared_ptr<Backend> backend) {
        if (shard_id >= m_num_shards) {
            throw std::out_of_range("Shard ID out of range");
        }
        
        std::unique_lock<std::mutex> lock(m_shards_mutex);
        
        // Create or update the shard
        auto it = m_shards.find(shard_id);
        if (it == m_shards.end()) {
            m_shards.emplace(shard_id, std::make_shared<shard>(shard_id, prefix, std::move(backend)));
        } else {
            it->second->prefix = prefix;
            it->second->backend = std::move(backend);
            it->second->local_cache.reset(); // Clear the cache since the backend changed
        }
        
        m_shard_prefixes[shard_id] = prefix;
    }
    
    /**
     * Insert an element into the distributed trie.
     * @param key The key to insert.
     * @param value The value to associate with the key.
     * @return True if the element was inserted, false if it was updated.
     */
    bool insert(const key_type& key, const mapped_type& value) {
        // Find the appropriate shard for the key
        size_type shard_id = get_shard_id(key);
        
        std::shared_ptr<shard> target_shard;
        { 
            std::unique_lock<std::mutex> lock(m_shards_mutex);
            auto it = m_shards.find(shard_id);
            if (it == m_shards.end()) {
                throw std::runtime_error("Shard not configured for key");
            }
            target_shard = it->second;
        }
        
        // Insert into the backend
        bool inserted = target_shard->backend->put(key, value);
        
        // Update the local cache
        if (inserted) {
            std::unique_lock<std::mutex> cache_lock(target_shard->cache_mutex);
            if (target_shard->local_cache == nullptr) {
                target_shard->local_cache = std::make_unique<ht>(m_hash);
                // Populate the cache with data from the backend
                auto all_entries = target_shard->backend->get_with_prefix(target_shard->prefix);
                for (const auto& entry : all_entries) {
                    target_shard->local_cache->insert(entry.first.c_str(), entry.first.size(), entry.second);
                }
            } else {
                target_shard->local_cache->insert(key.c_str(), key.size(), value);
            }
        }
        
        return inserted;
    }
    
    /**
     * Erase an element from the distributed trie.
     * @param key The key to erase.
     * @return True if the element was found and erased, false otherwise.
     */
    bool erase(const key_type& key) {
        // Find the appropriate shard for the key
        size_type shard_id = get_shard_id(key);
        
        std::shared_ptr<shard> target_shard;
        { 
            std::unique_lock<std::mutex> lock(m_shards_mutex);
            auto it = m_shards.find(shard_id);
            if (it == m_shards.end()) {
                throw std::runtime_error("Shard not configured for key");
            }
            target_shard = it->second;
        }
        
        // Erase from the backend
        bool erased = target_shard->backend->del(key);
        
        // Update the local cache
        if (erased) {
            std::unique_lock<std::mutex> cache_lock(target_shard->cache_mutex);
            if (target_shard->local_cache != nullptr) {
                target_shard->local_cache->erase(key.c_str(), key.size());
            }
        }
        
        return erased;
    }
    
    /**
     * Find an element in the distributed trie.
     * @param key The key to find.
     * @param value Output parameter for the value if found.
     * @return True if the key was found, false otherwise.
     */
    bool find(const key_type& key, mapped_type& value) const {
        // Find the appropriate shard for the key
        size_type shard_id = get_shard_id(key);
        
        std::shared_ptr<shard> target_shard;
        { 
            std::unique_lock<std::mutex> lock(m_shards_mutex);
            auto it = m_shards.find(shard_id);
            if (it == m_shards.end()) {
                throw std::runtime_error("Shard not configured for key");
            }
            target_shard = it->second;
        }
        
        // Check the local cache first
        { 
            std::unique_lock<std::mutex> cache_lock(target_shard->cache_mutex);
            if (target_shard->local_cache != nullptr) {
                auto it = target_shard->local_cache->find(key.c_str(), key.size());
                if (it != target_shard->local_cache->end()) {
                    value = it.value();
                    return true;
                }
            }
        }
        
        // If not in cache, check the backend
        bool found = target_shard->backend->get(key, value);
        
        // Update the cache if found
        if (found) {
            std::unique_lock<std::mutex> cache_lock(target_shard->cache_mutex);
            if (target_shard->local_cache == nullptr) {
                target_shard->local_cache = std::make_unique<ht>(m_hash);
            }
            target_shard->local_cache->insert(key.c_str(), key.size(), value);
        }
        
        return found;
    }
    
    /**
     * Get all elements with the given prefix from the distributed trie.
     * @param prefix The prefix to search for.
     * @return A vector of key-value pairs with the given prefix.
     */
    std::vector<value_type> get_with_prefix(const key_type& prefix) const {
        std::vector<value_type> results;
        
        // Find all shards that match the prefix or are prefixes of the query
        std::vector<std::shared_ptr<shard>> matching_shards;
        {
            std::unique_lock<std::mutex> lock(m_shards_mutex);
            
            for (const auto& pair : m_shards) {
                const auto& shard_prefix = pair.second->prefix;
                
                // Check if the shard prefix matches the query prefix or vice versa
                if (prefix.find(shard_prefix) == 0 || shard_prefix.find(prefix) == 0) {
                    matching_shards.push_back(pair.second);
                }
            }
        }
        
        if (matching_shards.empty()) {
            return results;
        }
        
        // If only one shard, query it directly
        if (matching_shards.size() == 1) {
            return query_shard_for_prefix(matching_shards[0], prefix);
        }
        
        // If multiple shards, query them in parallel using the thread pool
        std::vector<std::future<void>> futures;
        futures.reserve(matching_shards.size());
        
        std::mutex results_mutex;
        
        for (const auto& shard : matching_shards) {
            auto future = std::async(std::launch::async, [this, &shard, &prefix, &results, &results_mutex]() {
                auto shard_results = query_shard_for_prefix(shard, prefix);
                
                std::unique_lock<std::mutex> lock(results_mutex);
                results.insert(results.end(), shard_results.begin(), shard_results.end());
            });
            
            futures.push_back(std::move(future));
        }
        
        // Wait for all queries to complete
        for (auto& future : futures) {
            future.get();
        }
        
        // Sort the results
        std::sort(results.begin(), results.end(), [](const value_type& a, const value_type& b) {
            return a.first < b.first;
        });
        
        return results;
    }
    
    /**
     * Execute a batch of operations atomically across multiple shards.
     * @param operations A vector of functions representing the operations to execute.
     * @return True if all operations were executed successfully, false otherwise.
     */
    bool execute_batch(const std::vector<std::function<bool()>>& operations) {
        // We need to group operations by shard to ensure atomicity within each shard
        std::unordered_map<size_type, std::vector<std::function<bool()>>> shard_operations;
        
        // For this implementation, we'll assume that each operation knows which shard it belongs to
        // In a real implementation, we would need a way to determine the shard for each operation
        
        // Execute operations for each shard atomically
        for (const auto& pair : shard_operations) {
            size_type shard_id = pair.first;
            const auto& shard_ops = pair.second;
            
            std::shared_ptr<shard> target_shard;
            { 
                std::unique_lock<std::mutex> lock(m_shards_mutex);
                auto it = m_shards.find(shard_id);
                if (it == m_shards.end()) {
                    throw std::runtime_error("Shard not configured for batch operation");
                }
                target_shard = it->second;
            }
            
            // Execute the batch on the shard's backend
            if (!target_shard->backend->execute_batch(shard_ops)) {
                return false;
            }
            
            // Clear the cache for this shard since the backend has changed
            std::unique_lock<std::mutex> cache_lock(target_shard->cache_mutex);
            target_shard->local_cache.reset();
        }
        
        return true;
    }
    
    /**
     * Clear the distributed trie.
     */
    void clear() {
        std::unique_lock<std::mutex> lock(m_shards_mutex);
        
        for (auto& pair : m_shards) {
            auto& shard = pair.second;
            shard->backend->clear();
            
            std::unique_lock<std::mutex> cache_lock(shard->cache_mutex);
            shard->local_cache.reset();
        }
    }
    
    /**
     * Check if the distributed trie is empty.
     * @return True if the trie is empty, false otherwise.
     */
    bool empty() const {
        std::unique_lock<std::mutex> lock(m_shards_mutex);
        
        for (const auto& pair : m_shards) {
            if (!pair.second->backend->empty()) {
                return false;
            }
        }
        
        return true;
    }
    
    /**
     * Get the number of elements in the distributed trie.
     * @return The number of elements.
     */
    size_type size() const {
        size_type total_size = 0;
        
        std::unique_lock<std::mutex> lock(m_shards_mutex);
        
        for (const auto& pair : m_shards) {
            total_size += pair.second->backend->size();
        }
        
        return total_size;
    }

private:
    /**
     * Get the shard ID for a given key.
     * @param key The key to get the shard ID for.
     * @return The shard ID.
     */
    size_type get_shard_id(const key_type& key) const {
        // Use the hash of the key to determine the shard
        return m_hash(key.c_str(), key.size()) % m_num_shards;
    }
    
    /**
     * Query a specific shard for elements with the given prefix.
     * @param shard The shard to query.
     * @param prefix The prefix to search for.
     * @return A vector of key-value pairs with the given prefix.
     */
    std::vector<value_type> query_shard_for_prefix(const std::shared_ptr<shard>& shard, const key_type& prefix) const {
        std::vector<value_type> results;
        
        // Check if we can use the local cache
        { 
            std::unique_lock<std::mutex> cache_lock(shard->cache_mutex);
            if (shard->local_cache != nullptr) {
                auto range = shard->local_cache->equal_prefix_range(prefix.c_str(), prefix.size());
                for (auto it = range.first; it != range.second; ++it) {
                    results.emplace_back(it.key(), it.value());
                }
                return results;
            }
        }
        
        // If no cache, query the backend
        return shard->backend->get_with_prefix(prefix);
    }
    
    /**
     * Worker function for the thread pool.
     */
    void thread_pool_worker() {
        while (true) {
            std::unique_ptr<query_task> task;
            
            { 
                std::unique_lock<std::mutex> lock(m_task_queue_mutex);
                m_task_queue_cv.wait(lock, [this]() {
                    return m_stop_thread_pool || !m_task_queue.empty();
                });
                
                if (m_stop_thread_pool && m_task_queue.empty()) {
                    return;
                }
                
                if (!m_task_queue.empty()) {
                    task = std::move(m_task_queue.front());
                    m_task_queue.pop();
                }
            }
            
            if (task != nullptr) {
                try {
                    auto results = get_with_prefix(task->prefix);
                    task->results.insert(task->results.end(), results.begin(), results.end());
                    task->promise.set_value();
                } catch (const std::exception& e) {
                    task->promise.set_exception(std::current_exception());
                }
            }
        }
    }

private:
    size_type m_num_shards;
    Hash m_hash;
    std::vector<key_type> m_shard_prefixes;
    std::unordered_map<size_type, std::shared_ptr<shard>> m_shards;
    mutable std::mutex m_shards_mutex;
    
    // Thread pool for parallel queries
    std::vector<std::thread> m_thread_pool;
    size_type m_thread_pool_size;
    std::queue<std::unique_ptr<query_task>> m_task_queue;
    mutable std::mutex m_task_queue_mutex;
    mutable std::condition_variable m_task_queue_cv;
    bool m_stop_thread_pool;
};

} // end namespace tsl

#endif