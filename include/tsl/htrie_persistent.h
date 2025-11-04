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
#ifndef TSL_HTRIE_PERSISTENT_H
#define TSL_HTRIE_PERSISTENT_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <string>
#include <vector>
#include <unordered_map>
#include <map>
#include <mutex>

#include "htrie_hash.h"

namespace tsl {

/**
 * Implementation of a persistent HAT-trie with incremental snapshots and
 * differential query support.
 *
 * This class provides a way to persist a HAT-trie to disk and perform
 * incremental updates and queries across different versions.
 */
template <class CharT, class T, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t>
class htrie_persistent {
private:
    using ht = tsl::detail_htrie_hash::htrie_hash<CharT, T, Hash, KeySizeT>;
    using node_ptr = std::unique_ptr<typename ht::anode>;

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
     * A snapshot represents a version of the trie at a specific point in time.
     */
    class snapshot {
        friend class htrie_persistent;

    public:
        snapshot() noexcept : m_version(0), m_parent_version(0), m_trie(nullptr) {}
        snapshot(const snapshot&) = delete;
        snapshot& operator=(const snapshot&) = delete;
        
        snapshot(snapshot&& other) noexcept
            : m_version(other.m_version),
              m_parent_version(other.m_parent_version),
              m_trie(std::move(other.m_trie)) {
            other.m_version = 0;
            other.m_parent_version = 0;
        }
        
        snapshot& operator=(snapshot&& other) noexcept {
            if (this != &other) {
                m_version = other.m_version;
                m_parent_version = other.m_parent_version;
                m_trie = std::move(other.m_trie);
                
                other.m_version = 0;
                other.m_parent_version = 0;
            }
            return *this;
        }
        
        ~snapshot() = default;
        
        /**
         * Get the version number of this snapshot.
         */
        size_type version() const noexcept { return m_version; }
        
        /**
         * Get the version number of the parent snapshot.
         */
        size_type parent_version() const noexcept { return m_parent_version; }
        
        /**
         * Check if the snapshot is empty.
         */
        bool empty() const noexcept { return m_trie == nullptr || m_trie->empty(); }
        
        /**
         * Get the number of elements in the snapshot.
         */
        size_type size() const noexcept { return m_trie == nullptr ? 0 : m_trie->size(); }
        
        /**
         * Find an element in the snapshot.
         */
        const_iterator find(const CharT* key, size_type key_size) const {
            if (m_trie == nullptr) {
                return const_iterator();
            }
            return m_trie->find(key, key_size);
        }
        
        /**
         * Find an element in the snapshot.
         */
        const_iterator find(const std::basic_string<CharT>& key) const {
            return find(key.c_str(), key.size());
        }
        
#ifdef TSL_HT_HAS_STRING_VIEW
        /**
         * Find an element in the snapshot.
         */
        const_iterator find(std::basic_string_view<CharT> key) const {
            return find(key.data(), key.size());
        }
#endif
        
        /**
         * Get a range of elements with the given prefix.
         */
        std::pair<const_prefix_iterator, const_prefix_iterator>
        equal_prefix_range(const CharT* prefix, size_type prefix_size) const {
            if (m_trie == nullptr) {
                return std::make_pair(const_prefix_iterator(), const_prefix_iterator());
            }
            return m_trie->equal_prefix_range(prefix, prefix_size);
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
        std::pair<const_prefix_iterator, const_prefix_iterator>
        equal_prefix_range(std::basic_string_view<CharT> prefix) const {
            return equal_prefix_range(prefix.data(), prefix.size());
        }
#endif

    private:
        snapshot(size_type version, size_type parent_version, std::unique_ptr<ht> trie)
            : m_version(version),
              m_parent_version(parent_version),
              m_trie(std::move(trie)) {}
        
        size_type m_version;
        size_type m_parent_version;
        std::unique_ptr<ht> m_trie;
    };

public:
    /**
     * Create a new persistent HAT-trie.
     * @param storage_path The path where the persistent data will be stored.
     * @param hash The hash function to use.
     */
    explicit htrie_persistent(const std::string& storage_path, const Hash& hash = Hash())
        : m_storage_path(storage_path),
          m_hash(hash),
          m_current_version(0),
          m_last_snapshot_version(0) {
        // Create the storage directory if it doesn't exist
        std::filesystem::create_directories(storage_path);
        
        // Load the latest snapshot
        load_latest_snapshot();
    }
    
    htrie_persistent(const htrie_persistent&) = delete;
    htrie_persistent& operator=(const htrie_persistent&) = delete;
    
    htrie_persistent(htrie_persistent&& other) noexcept
        : m_storage_path(std::move(other.m_storage_path)),
          m_hash(std::move(other.m_hash)),
          m_current_trie(std::move(other.m_current_trie)),
          m_snapshots(std::move(other.m_snapshots)),
          m_current_version(other.m_current_version),
          m_last_snapshot_version(other.m_last_snapshot_version) {
        other.m_current_version = 0;
        other.m_last_snapshot_version = 0;
    }
    
    htrie_persistent& operator=(htrie_persistent&& other) noexcept {
        if (this != &other) {
            m_storage_path = std::move(other.m_storage_path);
            m_hash = std::move(other.m_hash);
            m_current_trie = std::move(other.m_current_trie);
            m_snapshots = std::move(other.m_snapshots);
            m_current_version = other.m_current_version;
            m_last_snapshot_version = other.m_last_snapshot_version;
            
            other.m_current_version = 0;
            other.m_last_snapshot_version = 0;
        }
        return *this;
    }
    
    ~htrie_persistent() = default;
    
    /**
     * Insert an element into the trie.
     */
    template <class... ValueArgs>
    std::pair<iterator, bool> insert(const CharT* key, size_type key_size, ValueArgs&&... value_args) {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        if (m_current_trie == nullptr) {
            m_current_trie = std::make_unique<ht>(m_hash);
        }
        
        auto result = m_current_trie->insert(key, key_size, std::forward<ValueArgs>(value_args)...);
        if (result.second) {
            m_current_version++;
        }
        
        return result;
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
        std::lock_guard<std::mutex> lock(m_mutex);
        
        if (m_current_trie == nullptr) {
            return iterator();
        }
        
        auto result = m_current_trie->erase(pos);
        m_current_version++;
        
        return result;
    }
    
    /**
     * Erase an element from the trie.
     */
    size_type erase(const CharT* key, size_type key_size) {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        if (m_current_trie == nullptr) {
            return 0;
        }
        
        auto result = m_current_trie->erase(key, key_size);
        if (result > 0) {
            m_current_version++;
        }
        
        return result;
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
     * Create a new snapshot of the current trie state.
     * @param merge_threshold The number of versions to keep before merging (default: 10).
     * @return The new snapshot.
     */
    snapshot create_snapshot(size_type merge_threshold = 10) {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        if (m_current_trie == nullptr || m_current_trie->empty()) {
            return snapshot();
        }
        
        // Create a new snapshot
        size_type snapshot_version = m_current_version;
        size_type parent_version = m_last_snapshot_version;
        
        auto new_trie = std::make_unique<ht>(*m_current_trie);
        auto new_snapshot = snapshot(snapshot_version, parent_version, std::move(new_trie));
        
        // Store the snapshot in memory
        m_snapshots.emplace(snapshot_version, std::move(new_snapshot));
        
        // Write the snapshot to disk
        write_snapshot(snapshot_version);
        
        // Update the last snapshot version
        m_last_snapshot_version = snapshot_version;
        
        // Check if we need to merge old snapshots
        if (merge_threshold > 0 && m_snapshots.size() > merge_threshold) {
            merge_old_snapshots();
        }
        
        return m_snapshots.at(snapshot_version);
    }
    
    /**
     * Get a snapshot by its version number.
     * @param version The version number of the snapshot.
     * @return The snapshot if found, otherwise an empty snapshot.
     */
    snapshot get_snapshot(size_type version) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Check if the snapshot is in memory
        auto it = m_snapshots.find(version);
        if (it != m_snapshots.end()) {
            return it->second;
        }
        
        // Try to load the snapshot from disk
        auto loaded_snapshot = load_snapshot(version);
        if (loaded_snapshot.version() == version) {
            // Store the loaded snapshot in memory
            m_snapshots.emplace(version, std::move(loaded_snapshot));
            return m_snapshots.at(version);
        }
        
        // Snapshot not found
        return snapshot();
    }
    
    /**
     * Get the latest snapshot.
     * @return The latest snapshot if exists, otherwise an empty snapshot.
     */
    snapshot get_latest_snapshot() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        if (m_last_snapshot_version == 0) {
            return snapshot();
        }
        
        return get_snapshot(m_last_snapshot_version);
    }
    
    /**
     * Query the difference between two snapshots.
     * @param from_version The starting version.
     * @param to_version The ending version.
     * @param callback A function called for each change (parameters: key, value, is_insertion).
     * @return True if the query was successful, false otherwise.
     */
    template <typename Callback>
    bool query_difference(size_type from_version, size_type to_version, Callback&& callback) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Validate versions
        if (from_version > to_version || from_version == 0) {
            return false;
        }
        
        // Get the snapshots
        auto from_snapshot = get_snapshot(from_version);
        auto to_snapshot = get_snapshot(to_version);
        
        if (from_snapshot.empty() || to_snapshot.empty()) {
            return false;
        }
        
        // Query the difference
        query_difference_impl(*from_snapshot.m_trie, *to_snapshot.m_trie, std::forward<Callback>(callback));
        
        return true;
    }
    
    /**
     * Clear the current trie and all snapshots.
     */
    void clear() noexcept {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        m_current_trie.reset();
        m_snapshots.clear();
        m_current_version = 0;
        m_last_snapshot_version = 0;
        
        // Delete all files in the storage directory
        for (const auto& entry : std::filesystem::directory_iterator(m_storage_path)) {
            std::filesystem::remove_all(entry.path());
        }
    }
    
    /**
     * Check if the trie is empty.
     */
    bool empty() const noexcept {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_current_trie == nullptr || m_current_trie->empty();
    }
    
    /**
     * Get the number of elements in the current trie.
     */
    size_type size() const noexcept {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_current_trie == nullptr ? 0 : m_current_trie->size();
    }
    
    /**
     * Find an element in the current trie.
     */
    iterator find(const CharT* key, size_type key_size) {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_current_trie == nullptr ? iterator() : m_current_trie->find(key, key_size);
    }
    
    /**
     * Find an element in the current trie.
     */
    const_iterator find(const CharT* key, size_type key_size) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_current_trie == nullptr ? const_iterator() : m_current_trie->find(key, key_size);
    }
    
    /**
     * Find an element in the current trie.
     */
    iterator find(const std::basic_string<CharT>& key) {
        return find(key.c_str(), key.size());
    }
    
    /**
     * Find an element in the current trie.
     */
    const_iterator find(const std::basic_string<CharT>& key) const {
        return find(key.c_str(), key.size());
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Find an element in the current trie.
     */
    iterator find(std::basic_string_view<CharT> key) {
        return find(key.data(), key.size());
    }
    
    /**
     * Find an element in the current trie.
     */
    const_iterator find(std::basic_string_view<CharT> key) const {
        return find(key.data(), key.size());
    }
    
    /**
     * Destructor.
     */
    ~htrie_persistent() {
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Make sure all resources are properly cleaned up
        m_current_trie.reset();
        m_snapshots.clear();
    }
#endif

private:
    /**
     * Load the latest snapshot from disk.
     */
    void load_latest_snapshot() {
        std::vector<size_type> snapshot_versions;
        
        // Scan the storage directory for snapshot files
        for (const auto& entry : std::filesystem::directory_iterator(m_storage_path)) {
            if (entry.is_regular_file()) {
                const std::string& filename = entry.path().filename().string();
                if (filename.substr(0, 9) == "snapshot_") {
                    try {
                        size_type version = std::stoull(filename.substr(9));
                        snapshot_versions.push_back(version);
                    } catch (...) {
                        // Ignore invalid filenames
                    }
                }
            }
        }
        
        if (snapshot_versions.empty()) {
            return;
        }
        
        // Find the latest version
        size_type latest_version = *std::max_element(snapshot_versions.begin(), snapshot_versions.end());
        
        // Load the latest snapshot
        auto snapshot = load_snapshot(latest_version);
        if (snapshot.version() == latest_version) {
            m_current_trie = std::move(snapshot.m_trie);
            m_current_version = latest_version;
            m_last_snapshot_version = latest_version;
            m_snapshots.emplace(latest_version, std::move(snapshot));
        }
    }
    
    /**
     * Load a snapshot from disk.
     */
    snapshot load_snapshot(size_type version) const {
        std::string filename = m_storage_path + "/snapshot_" + std::to_string(version);
        
        std::ifstream file(filename, std::ios::binary);
        if (!file.is_open()) {
            return snapshot();
        }
        
        // Read the snapshot header
        size_type snapshot_version = 0;
        size_type parent_version = 0;
        
        file.read(reinterpret_cast<char*>(&snapshot_version), sizeof(snapshot_version));
        file.read(reinterpret_cast<char*>(&parent_version), sizeof(parent_version));
        
        if (snapshot_version != version) {
            return snapshot();
        }
        
        // Read the trie
        auto trie = std::make_unique<ht>(m_hash);
        
        try {
            trie->deserialize(file, true);
        } catch (...) {
            return snapshot();
        }
        
        return snapshot(version, parent_version, std::move(trie));
    }
    
    /**
     * Write a snapshot to disk.
     */
    void write_snapshot(size_type version) const {
        std::string filename = m_storage_path + "/snapshot_" + std::to_string(version);
        
        std::ofstream file(filename, std::ios::binary);
        if (!file.is_open()) {
            throw std::runtime_error("Failed to open snapshot file for writing.");
        }
        
        // Write the snapshot header
        file.write(reinterpret_cast<const char*>(&version), sizeof(version));
        file.write(reinterpret_cast<const char*>(&m_last_snapshot_version), sizeof(m_last_snapshot_version));
        
        // Write the trie
        m_current_trie->serialize(file);
    }
    
    /**
     * Merge old snapshots to reduce storage usage.
     */
    void merge_old_snapshots() {
        // We'll keep the latest 3 snapshots and merge the rest
        if (m_snapshots.size() <= 3) {
            return;
        }
        
        // Sort the snapshots by version
        std::vector<size_type> versions;
        versions.reserve(m_snapshots.size());
        for (const auto& pair : m_snapshots) {
            versions.push_back(pair.first);
        }
        std::sort(versions.begin(), versions.end());
        
        // Merge all snapshots except the last 3
        size_type merge_up_to = versions[versions.size() - 3];
        
        // Find the earliest snapshot to merge
        size_type earliest_version = versions[0];
        
        // Create a merged trie starting from the earliest snapshot
        auto merged_trie = std::make_unique<ht>(*m_snapshots.at(earliest_version).m_trie);
        
        // Apply all changes from subsequent snapshots up to merge_up_to
        for (size_type i = 1; i < versions.size() && versions[i] <= merge_up_to; ++i) {
            size_type version = versions[i];
            auto& snapshot = m_snapshots.at(version);
            
            // Query the difference between this snapshot and its parent
            query_difference_impl(*merged_trie, *snapshot.m_trie, 
                [&merged_trie](const std::basic_string<CharT>& key, const T* value, bool is_insertion) {
                    if (is_insertion) {
                        merged_trie->insert(key.c_str(), key.size(), *value);
                    } else {
                        merged_trie->erase(key.c_str(), key.size());
                    }
                });
            
            // Delete the snapshot file
            std::string filename = m_storage_path + "/snapshot_" + std::to_string(version);
            std::filesystem::remove(filename);
            
            // Remove the snapshot from memory
            m_snapshots.erase(version);
        }
        
        // Update the earliest snapshot with the merged trie
        auto& earliest_snapshot = m_snapshots.at(earliest_version);
        earliest_snapshot.m_trie = std::move(merged_trie);
        earliest_snapshot.m_parent_version = 0; // This is now the root snapshot
        
        // Rewrite the merged snapshot to disk
        write_snapshot(earliest_version);
    }
    
    /**
     * Implementation of the difference query between two tries.
     */
    template <typename Callback>
    static void query_difference_impl(const ht& from_trie, const ht& to_trie, Callback&& callback) {
        // Iterate through all elements in the 'to' trie and check if they exist in the 'from' trie
        for (auto it = to_trie.begin(); it != to_trie.end(); ++it) {
            std::basic_string<CharT> key = it.key();
            
            auto from_it = from_trie.find(key.c_str(), key.size());
            if (from_it == from_trie.end()) {
                // Element was added
                callback(key, &it.value(), true);
            } else if (!std::equal_to<T>()(from_it.value(), it.value())) {
                // Element was modified
                callback(key, &it.value(), true);
            }
        }
        
        // Iterate through all elements in the 'from' trie and check if they exist in the 'to' trie
        for (auto it = from_trie.begin(); it != from_trie.end(); ++it) {
            std::basic_string<CharT> key = it.key();
            
            auto to_it = to_trie.find(key.c_str(), key.size());
            if (to_it == to_trie.end()) {
                // Element was removed
                callback(key, nullptr, false);
            }
        }
    }

private:
    std::string m_storage_path;
    Hash m_hash;
    std::unique_ptr<ht> m_current_trie;
    mutable std::unordered_map<size_type, snapshot> m_snapshots;
    size_type m_current_version;
    size_type m_last_snapshot_version;
    mutable std::mutex m_mutex;
};

} // end namespace tsl

#endif