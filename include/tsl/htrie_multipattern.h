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
#ifndef TSL_HTRIE_MULTIPATTERN_H
#define TSL_HTRIE_MULTIPATTERN_H

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <thread>
#include <condition_variable>

#include "htrie_hash.h"

namespace tsl {

/**
 * Implementation of a HAT-trie based multi-pattern string matching engine.
 *
 * This engine is designed to efficiently match multiple patterns against a
 * single text in linear time. It's particularly well suited for use cases
 * like network intrusion detection where you need to match tens of thousands
 * of patterns against a stream of data.
 */
template <class CharT, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t>
class htrie_multipattern {
private:
    using ht = tsl::detail_htrie_hash::htrie_hash<CharT, std::vector<size_t>, Hash, KeySizeT>;

public:
    using char_type = typename ht::char_type;
    using key_size_type = typename ht::key_size_type;
    using size_type = typename ht::size_type;
    using hasher = typename ht::hasher;

public:
    explicit htrie_multipattern(const Hash& hash = Hash())
        : m_ht(hash, ht::HASH_NODE_DEFAULT_MAX_LOAD_FACTOR,
               ht::DEFAULT_BURST_THRESHOLD) {}

    explicit htrie_multipattern(size_type burst_threshold, const Hash& hash = Hash())
        : m_ht(hash, ht::HASH_NODE_DEFAULT_MAX_LOAD_FACTOR, burst_threshold) {}

    /**
     * Insert a pattern into the engine.
     * @param pattern The pattern to insert.
     * @param pattern_size The size of the pattern.
     * @param id The id associated with the pattern (default: next available id).
     * @return The id associated with the inserted pattern.
     */
    size_type insert(const CharT* pattern, size_type pattern_size, size_type id = SIZE_MAX) {
        if (pattern_size == 0) {
            return SIZE_MAX;
        }

        size_type actual_id = id;
        if (actual_id == SIZE_MAX) {
            actual_id = m_next_id.fetch_add(1, std::memory_order_relaxed);
        }

        auto it = m_ht.find(pattern, pattern_size);
        if (it != m_ht.end()) {
            // Pattern already exists, add the id to the list
            it.value().push_back(actual_id);
        } else {
            // Pattern doesn't exist, create a new entry
            m_ht.insert(pattern, pattern_size, std::vector<size_type>{actual_id});
        }

        return actual_id;
    }

    /**
     * Insert a pattern into the engine.
     * @param pattern The pattern to insert.
     * @param id The id associated with the pattern (default: next available id).
     * @return The id associated with the inserted pattern.
     */
    size_type insert(const std::basic_string<CharT>& pattern, size_type id = SIZE_MAX) {
        return insert(pattern.c_str(), pattern.size(), id);
    }

#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Insert a pattern into the engine.
     * @param pattern The pattern to insert.
     * @param id The id associated with the pattern (default: next available id).
     * @return The id associated with the inserted pattern.
     */
    size_type insert(std::basic_string_view<CharT> pattern, size_type id = SIZE_MAX) {
        return insert(pattern.data(), pattern.size(), id);
    }
#endif

    /**
     * Remove a pattern from the engine.
     * @param pattern The pattern to remove.
     * @param pattern_size The size of the pattern.
     * @param id The id associated with the pattern (default: remove all ids).
     * @return The number of ids removed.
     */
    size_type erase(const CharT* pattern, size_type pattern_size, size_type id = SIZE_MAX) {
        auto it = m_ht.find(pattern, pattern_size);
        if (it == m_ht.end()) {
            return 0;
        }

        auto& ids = it.value();
        size_type removed = 0;

        if (id == SIZE_MAX) {
            // Remove all ids for this pattern
            removed = ids.size();
            m_ht.erase(it);
        } else {
            // Remove specific id
            auto id_it = std::find(ids.begin(), ids.end(), id);
            if (id_it != ids.end()) {
                ids.erase(id_it);
                removed = 1;

                if (ids.empty()) {
                    m_ht.erase(it);
                }
            }
        }

        return removed;
    }

    /**
     * Remove a pattern from the engine.
     * @param pattern The pattern to remove.
     * @param id The id associated with the pattern (default: remove all ids).
     * @return The number of ids removed.
     */
    size_type erase(const std::basic_string<CharT>& pattern, size_type id = SIZE_MAX) {
        return erase(pattern.c_str(), pattern.size(), id);
    }

#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Remove a pattern from the engine.
     * @param pattern The pattern to remove.
     * @param id The id associated with the pattern (default: remove all ids).
     * @return The number of ids removed.
     */
    size_type erase(std::basic_string_view<CharT> pattern, size_type id = SIZE_MAX) {
        return erase(pattern.data(), pattern.size(), id);
    }
#endif

    /**
     * Match all patterns against the given text.
     * @param text The text to search.
     * @param text_size The size of the text.
     * @param callback A function called for each match (parameters: start position, end position, pattern id).
     * @param thread_count The number of threads to use for parallel matching (default: 1).
     */
    template <typename Callback>
    void match(const CharT* text, size_type text_size, Callback&& callback, size_type thread_count = 1) const {
        if (text_size == 0 || thread_count == 0) {
            return;
        }

        if (thread_count == 1) {
            // Single-threaded matching
            match_single_threaded(text, text_size, std::forward<Callback>(callback));
        } else {
            // Multi-threaded matching
            match_multi_threaded(text, text_size, std::forward<Callback>(callback), thread_count);
        }
    }

    /**
     * Match all patterns against the given text.
     * @param text The text to search.
     * @param callback A function called for each match (parameters: start position, end position, pattern id).
     * @param thread_count The number of threads to use for parallel matching (default: 1).
     */
    template <typename Callback>
    void match(const std::basic_string<CharT>& text, Callback&& callback, size_type thread_count = 1) const {
        match(text.c_str(), text.size(), std::forward<Callback>(callback), thread_count);
    }

#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Match all patterns against the given text.
     * @param text The text to search.
     * @param callback A function called for each match (parameters: start position, end position, pattern id).
     * @param thread_count The number of threads to use for parallel matching (default: 1).
     */
    template <typename Callback>
    void match(std::basic_string_view<CharT> text, Callback&& callback, size_type thread_count = 1) const {
        match(text.data(), text.size(), std::forward<Callback>(callback), thread_count);
    }
#endif

    /**
     * Clear all patterns from the engine.
     */
    void clear() noexcept {
        m_ht.clear();
        m_next_id.store(0, std::memory_order_relaxed);
    }

    /**
     * Check if the engine is empty.
     */
    bool empty() const noexcept {
        return m_ht.empty();
    }

    /**
     * Get the number of patterns in the engine.
     */
    size_type size() const noexcept {
        return m_ht.size();
    }

    /**
     * Get the number of unique patterns in the engine.
     */
    size_type unique_patterns_count() const noexcept {
        return m_ht.size();
    }

    /**
     * Get the total number of pattern-id pairs in the engine.
     */
    size_type total_patterns_count() const {
        size_type count = 0;
        for (auto it = m_ht.begin(); it != m_ht.end(); ++it) {
            count += it.value().size();
        }
        return count;
    }

private:
    /**
     * Single-threaded matching implementation.
     */
    template <typename Callback>
    void match_single_threaded(const CharT* text, size_type text_size, Callback&& callback) const {
        if (m_ht.empty()) {
            return;
        }

        const typename ht::anode* root = m_ht.m_root.get();
        if (root == nullptr) {
            return;
        }

        for (size_type i = 0; i < text_size; ++i) {
            const typename ht::anode* current_node = root;
            size_type j = i;
            
            while (current_node != nullptr && j < text_size) {
                const CharT c = text[j];
                
                if (current_node->is_trie_node()) {
                    const typename ht::trie_node& tnode = current_node->as_trie_node();
                    
                    // Check if there's a pattern ending at this node
                    if (tnode.val_node() != nullptr) {
                        for (size_type id : tnode.val_node()->m_value) {
                            callback(i, j, id);
                        }
                    }
                    
                    // Check child node for next character
                    const auto& child = tnode.child(c);
                    if (child == nullptr) {
                        break;
                    }
                    
                    current_node = child.get();
                    j++;
                } else if (current_node->is_hash_node()) {
                    const typename ht::hash_node& hnode = current_node->as_hash_node();
                    
                    // Check all possible suffixes starting from current position
                    size_type max_suffix_len = text_size - j;
                    for (size_type suffix_len = 1; suffix_len <= max_suffix_len; ++suffix_len) {
                        auto it = hnode.array_hash().find_ks(text + j, suffix_len);
                        if (it != hnode.array_hash().end()) {
                            for (size_type id : it.value()) {
                                callback(i, j + suffix_len - 1, id);
                            }
                        }
                    }
                    
                    // Check if there's a pattern ending at the empty suffix
                    auto it = hnode.array_hash().find_ks("");
                    if (it != hnode.array_hash().end()) {
                        for (size_type id : it.value()) {
                            callback(i, j, id);
                        }
                    }
                    
                    break;
                } else {
                    break;
                }
            }
            
            // Check if there's a pattern ending at the last node
            while (current_node != nullptr) {
                if (current_node->is_trie_node()) {
                    const typename ht::trie_node& tnode = current_node->as_trie_node();
                    if (tnode.val_node() != nullptr) {
                        for (size_type id : tnode.val_node()->m_value) {
                            callback(i, j, id);
                        }
                    }
                } else if (current_node->is_hash_node()) {
                    const typename ht::hash_node& hnode = current_node->as_hash_node();
                    auto it = hnode.array_hash().find_ks("");
                    if (it != hnode.array_hash().end()) {
                        for (size_type id : it.value()) {
                            callback(i, j, id);
                        }
                    }
                }
                
                current_node = current_node->parent();
            }
        }
    }
    
    /**
     * Multi-threaded matching implementation.
     */
    template <typename Callback>
    void match_multi_threaded(const CharT* text, size_type text_size, Callback&& callback, size_type thread_count) const {
        if (m_ht.empty() || thread_count == 0) {
            return;
        }
        
        // Calculate the maximum pattern length to determine the overlap needed between chunks
        size_type max_pattern_length = 0;
        for (auto it = m_ht.begin(); it != m_ht.end(); ++it) {
            max_pattern_length = std::max(max_pattern_length, it.key_size());
        }
        
        // Calculate chunk size for each thread
        size_type chunk_size = text_size / thread_count;
        if (chunk_size == 0) {
            chunk_size = text_size;
            thread_count = 1;
        }
        
        // Create a vector to hold the threads
        std::vector<std::thread> threads;
        threads.reserve(thread_count);
        
        // Mutex to protect the callback function
        std::mutex callback_mutex;
        
        // Launch threads
        for (size_type i = 0; i < thread_count; ++i) {
            size_type start = i * chunk_size;
            size_type end = (i == thread_count - 1) ? text_size : (i + 1) * chunk_size;
            
            // Add overlap to the start of the chunk (except for the first chunk)
            size_type overlap_start = start;
            if (i > 0) {
                overlap_start = std::max(static_cast<size_type>(0), start - max_pattern_length + 1);
            }
            
            // Each thread will process its own chunk of the text with overlap
            threads.emplace_back([this, text, overlap_start, end, start, &callback, &callback_mutex]() {
                // Create a local callback that locks the mutex before calling the actual callback
                auto thread_callback = [&callback, &callback_mutex, start](size_type match_start, size_type match_end, size_type id) {
                    // Only report matches that start within the thread's actual chunk (not the overlap)
                    if (match_start >= start) {
                        std::lock_guard<std::mutex> lock(callback_mutex);
                        callback(match_start, match_end, id);
                    }
                };
                
                // Match the chunk with overlap
                match_single_threaded(text + overlap_start, end - overlap_start, thread_callback);
            });
        }
        
        // Wait for all threads to finish
        for (auto& thread : threads) {
            thread.join();
        }
    }

private:
    ht m_ht;
    std::atomic<size_type> m_next_id{0};
};

} // end namespace tsl

#endif