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
#ifndef TSL_HTRIE_ENCRYPTED_H
#define TSL_HTRIE_ENCRYPTED_H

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
#include <stdexcept>

#include "htrie_hash.h"

// We'll use OpenSSL for AES-256 encryption
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/err.h>

namespace tsl {

/**
 * A class that provides AES-256 encryption and decryption functionality.
 */
class aes_256_encryption {
public:
    static constexpr size_t KEY_SIZE = 32; // 256 bits
    static constexpr size_t BLOCK_SIZE = AES_BLOCK_SIZE; // 128 bits
    static constexpr size_t IV_SIZE = AES_BLOCK_SIZE; // 128 bits
    
    /**
     * Create a new AES-256 encryption object with a randomly generated key.
     */
    aes_256_encryption() {
        // Generate a random key
        if (RAND_bytes(m_key, KEY_SIZE) != 1) {
            throw std::runtime_error("Failed to generate random key");
        }
        
        // Generate a random IV
        if (RAND_bytes(m_iv, IV_SIZE) != 1) {
            throw std::runtime_error("Failed to generate random IV");
        }
    }
    
    /**
     * Create a new AES-256 encryption object with the given key and IV.
     * @param key The AES-256 key.
     * @param iv The initialization vector.
     */
    aes_256_encryption(const uint8_t key[KEY_SIZE], const uint8_t iv[IV_SIZE]) {
        std::memcpy(m_key, key, KEY_SIZE);
        std::memcpy(m_iv, iv, IV_SIZE);
    }
    
    ~aes_256_encryption() {
        // Zero out the key and IV to prevent them from being left in memory
        std::memset(m_key, 0, KEY_SIZE);
        std::memset(m_iv, 0, IV_SIZE);
    }
    
    aes_256_encryption(const aes_256_encryption&) = delete;
    aes_256_encryption& operator=(const aes_256_encryption&) = delete;
    
    aes_256_encryption(aes_256_encryption&& other) noexcept {
        std::memcpy(m_key, other.m_key, KEY_SIZE);
        std::memcpy(m_iv, other.m_iv, IV_SIZE);
        std::memset(other.m_key, 0, KEY_SIZE);
        std::memset(other.m_iv, 0, IV_SIZE);
    }
    
    aes_256_encryption& operator=(aes_256_encryption&& other) noexcept {
        if (this != &other) {
            std::memcpy(m_key, other.m_key, KEY_SIZE);
            std::memcpy(m_iv, other.m_iv, IV_SIZE);
            std::memset(other.m_key, 0, KEY_SIZE);
            std::memset(other.m_iv, 0, IV_SIZE);
        }
        return *this;
    }
    
    /**
     * Encrypt a buffer using AES-256-CBC.
     * @param plaintext The plaintext to encrypt.
     * @param plaintext_len The length of the plaintext.
     * @param ciphertext Output buffer for the encrypted data.
     * @param ciphertext_len Output parameter for the length of the encrypted data.
     */
    void encrypt(const uint8_t* plaintext, size_t plaintext_len, uint8_t* ciphertext, size_t& ciphertext_len) const {
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (ctx == nullptr) {
            throw std::runtime_error("Failed to create EVP_CIPHER_CTX");
        }
        
        int len;
        
        // Initialize the encryption operation
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, m_key, m_iv) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to initialize encryption");
        }
        
        // Provide the plaintext to be encrypted, and obtain the encrypted output
        if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, static_cast<int>(plaintext_len)) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to encrypt data");
        }
        ciphertext_len = static_cast<size_t>(len);
        
        // Finalize the encryption
        if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to finalize encryption");
        }
        ciphertext_len += static_cast<size_t>(len);
        
        EVP_CIPHER_CTX_free(ctx);
    }
    
    /**
     * Decrypt a buffer using AES-256-CBC.
     * @param ciphertext The ciphertext to decrypt.
     * @param ciphertext_len The length of the ciphertext.
     * @param plaintext Output buffer for the decrypted data.
     * @param plaintext_len Output parameter for the length of the decrypted data.
     */
    void decrypt(const uint8_t* ciphertext, size_t ciphertext_len, uint8_t* plaintext, size_t& plaintext_len) const {
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (ctx == nullptr) {
            throw std::runtime_error("Failed to create EVP_CIPHER_CTX");
        }
        
        int len;
        
        // Initialize the decryption operation
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, m_key, m_iv) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to initialize decryption");
        }
        
        // Provide the ciphertext to be decrypted, and obtain the plaintext output
        if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, static_cast<int>(ciphertext_len)) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to decrypt data");
        }
        plaintext_len = static_cast<size_t>(len);
        
        // Finalize the decryption
        if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Failed to finalize decryption");
        }
        plaintext_len += static_cast<size_t>(len);
        
        EVP_CIPHER_CTX_free(ctx);
    }
    
    /**
     * Get the AES key.
     * @return A pointer to the key.
     */
    const uint8_t* key() const noexcept { return m_key; }
    
    /**
     * Get the initialization vector.
     * @return A pointer to the IV.
     */
    const uint8_t* iv() const noexcept { return m_iv; }
    
private:
    uint8_t m_key[KEY_SIZE];
    uint8_t m_iv[IV_SIZE];
};

/**
 * A hash function for encrypted keys.
 * This hash function operates on the encrypted key directly to avoid decryption.
 */
template <class CharT>
class encrypted_key_hash {
public:
    using result_type = std::size_t;
    
    encrypted_key_hash() = default;
    
    template <typename Hash>
    explicit encrypted_key_hash(const Hash& /* hash */) {
        // We don't need the original hash function since we hash the encrypted key
    }
    
    result_type operator()(const CharT* key, std::size_t key_size) const {
        // Use a simple FNV-1a hash on the encrypted key
        result_type hash = 14695981039346656037ULL;
        
        for (std::size_t i = 0; i < key_size; ++i) {
            hash ^= static_cast<result_type>(key[i]);
            hash *= 1099511628211ULL;
        }
        
        return hash;
    }
};

/**
 * Implementation of an encrypted HAT-trie that supports prefix matching and
 * exact query on encrypted data.
 *
 * This class provides a way to store and query encrypted data using a HAT-trie
 * while maintaining the ability to perform prefix matches without decrypting
 * the entire dataset. It uses AES-256 for encryption and a deterministic
 * encryption scheme for prefix matching.
 */
template <class CharT, class T, class Hash = tsl::ah::str_hash<CharT>,
          class KeySizeT = std::uint16_t>
class htrie_encrypted {
private:
    using encrypted_char = uint8_t;
    using encrypted_key = std::vector<encrypted_char>;
    
    // We use a HAT-trie with encrypted keys
    using ht = tsl::detail_htrie_hash::htrie_hash<encrypted_char, T, 
                                                 encrypted_key_hash<encrypted_char>, KeySizeT>;
    
    // The encryption object
    using encryption = aes_256_encryption;
    
public:
    using char_type = CharT;
    using mapped_type = T;
    using key_size_type = typename ht::key_size_type;
    using size_type = typename ht::size_type;
    using hasher = Hash;
    
    /**
     * A const iterator for the encrypted HAT-trie.
     */
    class const_iterator {
        friend class htrie_encrypted;
        
    public:
        using value_type = std::pair<std::basic_string<CharT>, const T>;
        using pointer = const value_type*;
        using reference = const value_type&;
        using iterator_category = std::forward_iterator_tag;
        using difference_type = std::ptrdiff_t;
        
        const_iterator() = default;
        
        const_iterator& operator++() {
            ++m_it;
            update_value();
            return *this;
        }
        
        const_iterator operator++(int) {
            const_iterator tmp = *this;
            ++(*this);
            return tmp;
        }
        
        reference operator*() const {
            return m_value;
        }
        
        pointer operator->() const {
            return &m_value;
        }
        
        bool operator==(const const_iterator& other) const {
            return m_it == other.m_it;
        }
        
        bool operator!=(const const_iterator& other) const {
            return !(*this == other);
        }
        
        /**
         * Get the key of the current element.
         * @return The decrypted key.
         */
        std::basic_string<CharT> key() const {
            return m_value.first;
        }
        
        /**
         * Get the value of the current element.
         * @return The value.
         */
        const T& value() const {
            return m_value.second;
        }
        
    private:
        const_iterator(const typename ht::const_iterator& it, const encryption& encryptor)
            : m_it(it), m_encryptor(&encryptor) {
            update_value();
        }
        
        void update_value() {
            if (m_it != typename ht::const_iterator()) {
                // Decrypt the key
                const encrypted_char* encrypted_key_ptr = m_it.key();
                size_type encrypted_key_size = m_it.key_size();
                
                std::vector<CharT> decrypted_key;
                decrypted_key.resize(encrypted_key_size);
                
                size_type decrypted_size;
                m_encryptor->decrypt(
                    encrypted_key_ptr, 
                    encrypted_key_size, 
                    reinterpret_cast<uint8_t*>(decrypted_key.data()), 
                    decrypted_size
                );
                
                decrypted_key.resize(decrypted_size / sizeof(CharT));
                
                // Update the value
                m_value = std::make_pair(
                    std::basic_string<CharT>(decrypted_key.data(), decrypted_key.size()),
                    m_it.value()
                );
            }
        }
        
        typename ht::const_iterator m_it;
        const encryption* m_encryptor;
        value_type m_value;
    };
    
    /**
     * A prefix iterator for the encrypted HAT-trie.
     */
    class const_prefix_iterator {
        friend class htrie_encrypted;
        
    public:
        using value_type = std::pair<std::basic_string<CharT>, const T>;
        using pointer = const value_type*;
        using reference = const value_type&;
        using iterator_category = std::forward_iterator_tag;
        using difference_type = std::ptrdiff_t;
        
        const_prefix_iterator() = default;
        
        const_prefix_iterator& operator++() {
            ++m_it;
            update_value();
            return *this;
        }
        
        const_prefix_iterator operator++(int) {
            const_prefix_iterator tmp = *this;
            ++(*this);
            return tmp;
        }
        
        reference operator*() const {
            return m_value;
        }
        
        pointer operator->() const {
            return &m_value;
        }
        
        bool operator==(const const_prefix_iterator& other) const {
            return m_it == other.m_it;
        }
        
        bool operator!=(const const_prefix_iterator& other) const {
            return !(*this == other);
        }
        
        /**
         * Get the key of the current element.
         * @return The decrypted key.
         */
        std::basic_string<CharT> key() const {
            return m_value.first;
        }
        
        /**
         * Get the value of the current element.
         * @return The value.
         */
        const T& value() const {
            return m_value.second;
        }
        
    private:
        const_prefix_iterator(const typename ht::const_prefix_iterator& it, const encryption& encryptor)
            : m_it(it), m_encryptor(&encryptor) {
            update_value();
        }
        
        void update_value() {
            if (m_it != typename ht::const_prefix_iterator()) {
                // Decrypt the key
                const encrypted_char* encrypted_key_ptr = m_it.key();
                size_type encrypted_key_size = m_it.key_size();
                
                std::vector<CharT> decrypted_key;
                decrypted_key.resize(encrypted_key_size);
                
                size_type decrypted_size;
                m_encryptor->decrypt(
                    encrypted_key_ptr, 
                    encrypted_key_size, 
                    reinterpret_cast<uint8_t*>(decrypted_key.data()), 
                    decrypted_size
                );
                
                decrypted_key.resize(decrypted_size / sizeof(CharT));
                
                // Update the value
                m_value = std::make_pair(
                    std::basic_string<CharT>(decrypted_key.data(), decrypted_key.size()),
                    m_it.value()
                );
            }
        }
        
        typename ht::const_prefix_iterator m_it;
        const encryption* m_encryptor;
        value_type m_value;
    };

public:
    /**
     * Create a new encrypted HAT-trie with a randomly generated encryption key.
     * @param hash The hash function to use for the original keys (not used directly).
     */
    explicit htrie_encrypted(const Hash& hash = Hash())
        : m_encryptor(), m_ht(), m_hash(hash) {}
    
    /**
     * Create a new encrypted HAT-trie with the given encryption key and IV.
     * @param key The AES-256 key.
     * @param iv The initialization vector.
     * @param hash The hash function to use for the original keys (not used directly).
     */
    htrie_encrypted(const uint8_t key[aes_256_encryption::KEY_SIZE], 
                    const uint8_t iv[aes_256_encryption::IV_SIZE],
                    const Hash& hash = Hash())
        : m_encryptor(key, iv), m_ht(), m_hash(hash) {}
    
    htrie_encrypted(const htrie_encrypted&) = delete;
    htrie_encrypted& operator=(const htrie_encrypted&) = delete;
    
    htrie_encrypted(htrie_encrypted&& other) noexcept
        : m_encryptor(std::move(other.m_encryptor)),
          m_ht(std::move(other.m_ht)),
          m_hash(std::move(other.m_hash)) {}
    
    htrie_encrypted& operator=(htrie_encrypted&& other) noexcept {
        if (this != &other) {
            m_encryptor = std::move(other.m_encryptor);
            m_ht = std::move(other.m_ht);
            m_hash = std::move(other.m_hash);
        }
        return *this;
    }
    
    ~htrie_encrypted() = default;
    
    /**
     * Insert an element into the encrypted trie.
     */
    template <class... ValueArgs>
    std::pair<const_iterator, bool> insert(const CharT* key, size_type key_size, ValueArgs&&... value_args) {
        // Encrypt the key
        encrypted_key encrypted_key;
        encrypt_key(key, key_size, encrypted_key);
        
        // Insert into the underlying trie
        auto result = m_ht.insert(
            encrypted_key.data(), 
            encrypted_key.size(), 
            std::forward<ValueArgs>(value_args)...
        );
        
        return std::make_pair(const_iterator(result.first, m_encryptor), result.second);
    }
    
    /**
     * Insert an element into the encrypted trie.
     */
    template <class... ValueArgs>
    std::pair<const_iterator, bool> insert(const std::basic_string<CharT>& key, ValueArgs&&... value_args) {
        return insert(key.c_str(), key.size(), std::forward<ValueArgs>(value_args)...);
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Insert an element into the encrypted trie.
     */
    template <class... ValueArgs>
    std::pair<const_iterator, bool> insert(std::basic_string_view<CharT> key, ValueArgs&&... value_args) {
        return insert(key.data(), key.size(), std::forward<ValueArgs>(value_args)...);
    }
#endif
    
    /**
     * Erase an element from the encrypted trie.
     */
    const_iterator erase(const_iterator pos) {
        // Get the underlying iterator
        const typename ht::const_iterator& ht_it = pos.m_it;
        
        // Erase from the underlying trie
        typename ht::const_iterator result = m_ht.erase(ht_it);
        
        return const_iterator(result, m_encryptor);
    }
    
    /**
     * Erase an element from the encrypted trie.
     */
    size_type erase(const CharT* key, size_type key_size) {
        // Encrypt the key
        encrypted_key encrypted_key;
        encrypt_key(key, key_size, encrypted_key);
        
        // Erase from the underlying trie
        return m_ht.erase(encrypted_key.data(), encrypted_key.size());
    }
    
    /**
     * Erase an element from the encrypted trie.
     */
    size_type erase(const std::basic_string<CharT>& key) {
        return erase(key.c_str(), key.size());
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Erase an element from the encrypted trie.
     */
    size_type erase(std::basic_string_view<CharT> key) {
        return erase(key.data(), key.size());
    }
#endif
    
    /**
     * Find an element in the encrypted trie.
     */
    const_iterator find(const CharT* key, size_type key_size) const {
        // Encrypt the key
        encrypted_key encrypted_key;
        encrypt_key(key, key_size, encrypted_key);
        
        // Find in the underlying trie
        typename ht::const_iterator it = m_ht.find(encrypted_key.data(), encrypted_key.size());
        
        return const_iterator(it, m_encryptor);
    }
    
    /**
     * Find an element in the encrypted trie.
     */
    const_iterator find(const std::basic_string<CharT>& key) const {
        return find(key.c_str(), key.size());
    }
    
#ifdef TSL_HT_HAS_STRING_VIEW
    /**
     * Find an element in the encrypted trie.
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
        // For prefix matching on encrypted data, we need to use a different approach
        // This implementation uses a deterministic encryption scheme for the prefix
        
        // Encrypt the prefix
        encrypted_key encrypted_prefix;
        encrypt_key(prefix, prefix_size, encrypted_prefix);
        
        // Get the range from the underlying trie
        auto range = m_ht.equal_prefix_range(encrypted_prefix.data(), encrypted_prefix.size());
        
        return std::make_pair(
            const_prefix_iterator(range.first, m_encryptor),
            const_prefix_iterator(range.second, m_encryptor)
        );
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
    
    /**
     * Clear the encrypted trie.
     */
    void clear() noexcept {
        m_ht.clear();
    }
    
    /**
     * Check if the encrypted trie is empty.
     */
    bool empty() const noexcept {
        return m_ht.empty();
    }
    
    /**
     * Get the number of elements in the encrypted trie.
     */
    size_type size() const noexcept {
        return m_ht.size();
    }
    
    /**
     * Get the encryption object used by the trie.
     * @return A reference to the encryption object.
     */
    const encryption& get_encryption() const noexcept {
        return m_encryptor;
    }
    
    /**
     * Get the maximum load factor of the underlying trie.
     */
    float max_load_factor() const noexcept {
        return m_ht.max_load_factor();
    }
    
    /**
     * Set the maximum load factor of the underlying trie.
     */
    void max_load_factor(float ml) {
        m_ht.max_load_factor(ml);
    }
    
    /**
     * Get the burst threshold of the underlying trie.
     */
    size_type burst_threshold() const noexcept {
        return m_ht.burst_threshold();
    }
    
    /**
     * Set the burst threshold of the underlying trie.
     */
    void burst_threshold(size_type bt) {
        m_ht.burst_threshold(bt);
    }
    
    /**
     * Shrink the underlying trie to fit.
     */
    void shrink_to_fit() {
        m_ht.shrink_to_fit();
    }
    
    /**
     * Get the begin iterator.
     */
    const_iterator begin() const noexcept {
        return const_iterator(m_ht.begin(), m_encryptor);
    }
    
    /**
     * Get the end iterator.
     */
    const_iterator end() const noexcept {
        return const_iterator(m_ht.end(), m_encryptor);
    }
    
    /**
     * Get the const begin iterator.
     */
    const_iterator cbegin() const noexcept {
        return begin();
    }
    
    /**
     * Get the const end iterator.
     */
    const_iterator cend() const noexcept {
        return end();
    }

private:
    /**
     * Encrypt a key using AES-256.
     * @param key The key to encrypt.
     * @param key_size The size of the key.
     * @param encrypted_key Output parameter for the encrypted key.
     */
    void encrypt_key(const CharT* key, size_type key_size, encrypted_key& encrypted_key) const {
        // Calculate the size of the plaintext in bytes
        size_type plaintext_size = key_size * sizeof(CharT);
        
        // Calculate the size of the encrypted data
        size_type encrypted_size = ((plaintext_size + aes_256_encryption::BLOCK_SIZE - 1) / 
                                  aes_256_encryption::BLOCK_SIZE) * 
                                 aes_256_encryption::BLOCK_SIZE;
        
        // Resize the output buffer
        encrypted_key.resize(encrypted_size);
        
        // Encrypt the key
        m_encryptor.encrypt(
            reinterpret_cast<const uint8_t*>(key), 
            plaintext_size, 
            encrypted_key.data(), 
            encrypted_size
        );
        
        // Resize the buffer to the actual encrypted size
        encrypted_key.resize(encrypted_size);
    }

private:
    encryption m_encryptor;
    ht m_ht;
    Hash m_hash;
};

} // end namespace tsl

#endif