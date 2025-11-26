#ifndef TSL_HTRIE_EXCEPTIONS_H
#define TSL_HTRIE_EXCEPTIONS_H

#include <stdexcept>
#include <string>

namespace tsl {

/**
 * Base class for all hat-trie exceptions.
 */
class hat_trie_exception : public std::exception {
public:
    hat_trie_exception(std::string message, const char* file = nullptr, int line = -1)
        : m_message(std::move(message)), m_file(file ? file : ""), m_line(line) {}

    const char* what() const noexcept override {
        if (m_what.empty()) {
            m_what = m_message;
            if (!m_file.empty()) {
                m_what += " at " + m_file;
                if (m_line != -1) {
                    m_what += ":" + std::to_string(m_line);
                }
            }
        }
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

private:
    std::string m_message;
    std::string m_file;
    int m_line;
    mutable std::string m_what;
};

/**
 * Exception thrown when a null pointer is encountered.
 */
class nullptr_exception : public hat_trie_exception {
public:
    using hat_trie_exception::hat_trie_exception;
};

/**
 * Exception thrown during serialization or deserialization.
 */
class serialization_exception : public hat_trie_exception {
public:
    using hat_trie_exception::hat_trie_exception;
};

class file_exception : public serialization_exception {
public:
    using serialization_exception::serialization_exception;
};

class timeout_exception : public serialization_exception {
public:
    using serialization_exception::serialization_exception;
};

class data_integrity_exception : public serialization_exception {
public:
    using serialization_exception::serialization_exception;
};

/**
 * Exception thrown when a memory allocation fails or memory limits are exceeded.
 */
class memory_exception : public hat_trie_exception {
public:
    using hat_trie_exception::hat_trie_exception;
};

/**
 * Exception thrown when an iterator operation is invalid.
 */
class iterator_exception : public hat_trie_exception {
public:
    using hat_trie_exception::hat_trie_exception;
};

/**
 * Exception thrown when a key is invalid (e.g., too long).
 */
class key_exception : public hat_trie_exception {
public:
    using hat_trie_exception::hat_trie_exception;
};

} // namespace tsl

#ifdef HAT_TRIE_ENABLE_EXCEPTIONS
#define HAT_TRIE_THROW_EXCEPTION(exception_type, message) throw exception_type(message, __FILE__, __LINE__)
#else
#include <cassert>
#define HAT_TRIE_THROW_EXCEPTION(exception_type, message) assert(false && message)
#endif

#endif // TSL_HTRIE_EXCEPTIONS_H
