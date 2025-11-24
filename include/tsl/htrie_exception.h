#ifndef TSL_HT_EXCEPTION_H
#define TSL_HT_EXCEPTION_H

#include <exception>
#include <string>
#include <sstream>

namespace tsl {

/**
 * Base exception class for all hat-trie exceptions.
 */
class hat_trie_exception : public std::exception {
public:
    hat_trie_exception(const std::string& message, const std::string& file, int line)
        : m_message(message), m_file(file), m_line(line) {
        std::ostringstream oss;
        oss << "[" << m_file << ":" << m_line << "] " << m_message;
        m_what = oss.str();
    }

    const char* what() const noexcept override {
        return m_what.c_str();
    }

    const std::string& message() const noexcept {
        return m_message;
    }

    const std::string& file() const noexcept {
        return m_file;
    }

    int line() const noexcept {
        return m_line;
    }

protected:
    std::string m_message;
    std::string m_file;
    int m_line;
    std::string m_what;
};

/**
 * Exception thrown when a null pointer is encountered.
 */
class nullptr_exception : public hat_trie_exception {
public:
    nullptr_exception(const std::string& message, const std::string& file, int line)
        : hat_trie_exception(message, file, line) {}
};

/**
 * Exception thrown during serialization/deserialization.
 */
class serialization_exception : public hat_trie_exception {
public:
    serialization_exception(const std::string& message, const std::string& file, int line)
        : hat_trie_exception(message, file, line) {}
};

/**
 * Exception thrown when a memory allocation fails or memory limits are exceeded.
 */
class memory_exception : public hat_trie_exception {
public:
    memory_exception(const std::string& message, const std::string& file, int line)
        : hat_trie_exception(message, file, line) {}
};

/**
 * Exception thrown when an iterator is invalid or used incorrectly.
 */
class iterator_exception : public hat_trie_exception {
public:
    iterator_exception(const std::string& message, const std::string& file, int line)
        : hat_trie_exception(message, file, line) {}
};

/**
 * Exception thrown when a key is invalid (e.g., empty, too long, etc.).
 */
class key_exception : public hat_trie_exception {
public:
    key_exception(const std::string& message, const std::string& file, int line)
        : hat_trie_exception(message, file, line) {}
};

/**
 * Exception thrown when a timeout occurs during serialization/deserialization.
 */
class serialization_timeout_exception : public serialization_exception {
public:
    serialization_timeout_exception(const std::string& message, const std::string& file, int line)
        : serialization_exception(message, file, line) {}
};

/**
 * Exception thrown when a file operation fails during serialization/deserialization.
 */
class file_exception : public serialization_exception {
public:
    file_exception(const std::string& message, const std::string& file, int line)
        : serialization_exception(message, file, line) {}
};

/**
 * Exception thrown when data integrity is compromised during deserialization.
 */
class data_integrity_exception : public serialization_exception {
public:
    data_integrity_exception(const std::string& message, const std::string& file, int line)
        : serialization_exception(message, file, line) {}
};

/**
 * Exception thrown when memory allocation fails.
 */
class allocation_failure_exception : public memory_exception {
public:
    allocation_failure_exception(const std::string& message, const std::string& file, int line)
        : memory_exception(message, file, line) {}
};

/**
 * Exception thrown when memory usage exceeds limits.
 */
class memory_limit_exception : public memory_exception {
public:
    memory_limit_exception(const std::string& message, const std::string& file, int line)
        : memory_exception(message, file, line) {}
};

/**
 * Exception thrown when a key is too long.
 */
class key_too_long_exception : public key_exception {
public:
    key_too_long_exception(const std::string& message, const std::string& file, int line)
        : key_exception(message, file, line) {}
};

/**
 * Exception thrown when an empty key is encountered.
 */
class empty_key_exception : public key_exception {
public:
    empty_key_exception(const std::string& message, const std::string& file, int line)
        : key_exception(message, file, line) {}
};

/**
 * Exception thrown when an iterator is dereferenced after being invalidated.
 */
class invalid_iterator_exception : public iterator_exception {
public:
    invalid_iterator_exception(const std::string& message, const std::string& file, int line)
        : iterator_exception(message, file, line) {}
};

/**
 * Exception thrown when an iterator is used after being incremented past the end.
 */
class end_iterator_exception : public iterator_exception {
public:
    end_iterator_exception(const std::string& message, const std::string& file, int line)
        : iterator_exception(message, file, line) {}
};

/**
 * Exception thrown when a trie node is accessed but is null.
 */
class null_node_exception : public nullptr_exception {
public:
    null_node_exception(const std::string& message, const std::string& file, int line)
        : nullptr_exception(message, file, line) {}
};

/**
 * Exception thrown when a hash table element is accessed but is null.
 */
class null_element_exception : public nullptr_exception {
public:
    null_element_exception(const std::string& message, const std::string& file, int line)
        : nullptr_exception(message, file, line) {}
};

} // end namespace tsl

/**
 * Macros to throw exceptions with file and line information.
 */
#define TSL_HT_THROW_EXCEPTION(exc_type, message) \
    throw exc_type(message, __FILE__, __LINE__)

#define TSL_HT_THROW_NULLPTR(message) \
    TSL_HT_THROW_EXCEPTION(tsl::nullptr_exception, message)

#define TSL_HT_THROW_NULL_NODE(message) \
    TSL_HT_THROW_EXCEPTION(tsl::null_node_exception, message)

#define TSL_HT_THROW_NULL_ELEMENT(message) \
    TSL_HT_THROW_EXCEPTION(tsl::null_element_exception, message)

#define TSL_HT_THROW_SERIALIZATION(message) \
    TSL_HT_THROW_EXCEPTION(tsl::serialization_exception, message)

#define TSL_HT_THROW_SERIALIZATION_TIMEOUT(message) \
    TSL_HT_THROW_EXCEPTION(tsl::serialization_timeout_exception, message)

#define TSL_HT_THROW_FILE(message) \
    TSL_HT_THROW_EXCEPTION(tsl::file_exception, message)

#define TSL_HT_THROW_DATA_INTEGRITY(message) \
    TSL_HT_THROW_EXCEPTION(tsl::data_integrity_exception, message)

#define TSL_HT_THROW_MEMORY(message) \
    TSL_HT_THROW_EXCEPTION(tsl::memory_exception, message)

#define TSL_HT_THROW_ALLOCATION_FAILURE(message) \
    TSL_HT_THROW_EXCEPTION(tsl::allocation_failure_exception, message)

#define TSL_HT_THROW_MEMORY_LIMIT(message) \
    TSL_HT_THROW_EXCEPTION(tsl::memory_limit_exception, message)

#define TSL_HT_THROW_ITERATOR(message) \
    TSL_HT_THROW_EXCEPTION(tsl::iterator_exception, message)

#define TSL_HT_THROW_INVALID_ITERATOR(message) \
    TSL_HT_THROW_EXCEPTION(tsl::invalid_iterator_exception, message)

#define TSL_HT_THROW_END_ITERATOR(message) \
    TSL_HT_THROW_EXCEPTION(tsl::end_iterator_exception, message)

#define TSL_HT_THROW_KEY(message) \
    TSL_HT_THROW_EXCEPTION(tsl::key_exception, message)

#define TSL_HT_THROW_KEY_TOO_LONG(message) \
    TSL_HT_THROW_EXCEPTION(tsl::key_too_long_exception, message)

#define TSL_HT_THROW_EMPTY_KEY(message) \
    TSL_HT_THROW_EXCEPTION(tsl::empty_key_exception, message)

#endif // TSL_HT_EXCEPTION_H