#include "meowsec/logging.hpp"

#include "meowsec/text.hpp"

#include <spdlog/sinks/null_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/spdlog.h>

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <system_error>
#include <vector>

namespace meowsec::logging {

namespace {

std::mutex& mutex() {
    static std::mutex instance;
    return instance;
}

// The error message has its own lock: the error handler of spdlog can be
// called while the logger is created.
std::mutex& errorMutex() {
    static std::mutex instance;
    return instance;
}

bool initialized_{false};
LogSettings activeSettings_{};
std::string errorMessage_{};
std::shared_ptr<spdlog::logger> logger_{};

std::string environmentValue(const char* name) {
    const char* value = std::getenv(name);
    if (value == nullptr) {
        return {};
    }
    return std::string(value);
}

std::string trimLevel(const std::string& level) {
    std::string trimmed = text::trim(level);
    std::transform(trimmed.begin(), trimmed.end(), trimmed.begin(),
                   [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
    return trimmed;
}

// A level that is not known is replaced by "info"; the configuration stays
// usable, the report says which level is used.
spdlog::level::level_enum parseLevel(const std::string& level) {
    const std::string normalized = trimLevel(level);
    if (normalized == "trace") {
        return spdlog::level::trace;
    }
    if (normalized == "debug") {
        return spdlog::level::debug;
    }
    if (normalized == "info") {
        return spdlog::level::info;
    }
    if (normalized == "warn" || normalized == "warning") {
        return spdlog::level::warn;
    }
    if (normalized == "error" || normalized == "err") {
        return spdlog::level::err;
    }
    if (normalized == "critical" || normalized == "fatal") {
        return spdlog::level::critical;
    }
    if (normalized == "off" || normalized == "none") {
        return spdlog::level::off;
    }
    return spdlog::level::info;
}

bool parseBoolean(const std::string& value, bool fallback) {
    const std::string normalized = trimLevel(value);
    if (normalized.empty()) {
        return fallback;
    }
    if (normalized == "1" || normalized == "true" || normalized == "on" || normalized == "yes") {
        return true;
    }
    if (normalized == "0" || normalized == "false" || normalized == "off" || normalized == "no") {
        return false;
    }
    return fallback;
}

} // namespace

bool isKnownLevel(const std::string& level) {
    const std::string normalized = trimLevel(level);
    return normalized == "trace" || normalized == "debug" || normalized == "info" ||
           normalized == "warn" || normalized == "warning" || normalized == "error" || normalized == "err" ||
           normalized == "critical" || normalized == "fatal" || normalized == "off" || normalized == "none";
}

std::string defaultLogDirectory() {
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const DWORD written = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (written == 0) {
            break;
        }
        if (written < buffer.size()) {
            buffer.resize(written);
            break;
        }
        buffer.resize(buffer.size() * 2);
    }
    if (buffer.empty()) {
        return text::pathToUtf8(std::filesystem::current_path() / "logs");
    }
    return text::pathToUtf8(std::filesystem::path(buffer).parent_path() / "logs");
}

LogSettings settingsFromEnvironment() {
    LogSettings settings;
    settings.directory = defaultLogDirectory();

    const std::string directory = environmentValue("MEOWSEC_LOG_DIR");
    if (!directory.empty()) {
        settings.directory = directory;
    }
    settings.filePath = (std::filesystem::path(settings.directory) / "meowsec.log").string();

    settings.fileEnabled = parseBoolean(environmentValue("MEOWSEC_LOG_FILE"), true);

    const std::string maxSize = environmentValue("MEOWSEC_LOG_MAX_SIZE_MB");
    if (!maxSize.empty()) {
        try {
            const unsigned long long megabytes = std::stoull(maxSize);
            if (megabytes > 0) {
                settings.maxFileSizeBytes = static_cast<std::size_t>(megabytes) * 1024u * 1024u;
            }
        } catch (const std::exception&) {
            // An invalid value keeps the default.
        }
    }

    const std::string maxFiles = environmentValue("MEOWSEC_LOG_MAX_FILES");
    if (!maxFiles.empty()) {
        try {
            const long long count = std::stoll(maxFiles);
            if (count > 0) {
                settings.maxFiles = static_cast<std::size_t>(count);
            }
        } catch (const std::exception&) {
            // An invalid value keeps the default.
        }
    }

    const std::string level = environmentValue("MEOWSEC_LOG_LEVEL");
    if (!level.empty() && isKnownLevel(level)) {
        settings.level = trimLevel(level);
    }
    settings.stderrEnabled = parseBoolean(environmentValue("MEOWSEC_LOG_STDERR"), false);
    const std::string stderrLevel = environmentValue("MEOWSEC_LOG_STDERR_LEVEL");
    if (!stderrLevel.empty() && isKnownLevel(stderrLevel)) {
        settings.stderrLevel = trimLevel(stderrLevel);
    }
    return settings;
}

void initialize() {
    initialize(settingsFromEnvironment());
}

void initialize(const LogSettings& settings) {
    const std::lock_guard<std::mutex> lock(mutex());
    if (initialized_) {
        return;
    }
    initialized_ = true;
    activeSettings_ = settings;
    errorMessage_.clear();

    // A failure of the logger must not be written to stdout (the report
    // would not be valid JSON any more) and must not stop the application.
    spdlog::set_error_handler([](const std::string& message) {
        const std::lock_guard<std::mutex> errorLock(errorMutex());
        errorMessage_ = message;
    });

    std::vector<spdlog::sink_ptr> sinks;

    if (settings.fileEnabled) {
        try {
            std::error_code ec;
            std::filesystem::create_directories(settings.directory, ec);
            if (ec && !std::filesystem::is_directory(settings.directory)) {
                throw std::runtime_error("the log directory could not be created: " + settings.directory);
            }
            auto sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                settings.filePath, settings.maxFileSizeBytes, settings.maxFiles);
            sink->set_level(parseLevel(settings.level));
            sinks.push_back(std::move(sink));
        } catch (const std::exception& error) {
            errorMessage_ = std::string("the log file could not be created: ") + error.what();
        }
    }

    if (settings.stderrEnabled) {
        try {
            auto sink = std::make_shared<spdlog::sinks::stderr_sink_mt>();
            sink->set_level(parseLevel(settings.stderrLevel));
            sinks.push_back(std::move(sink));
        } catch (const std::exception& error) {
            errorMessage_ = std::string("the log on stderr could not be created: ") + error.what();
        }
    }

    if (sinks.empty()) {
        // Without a sink the logger discards everything. spdlog's own default
        // logger writes to stdout and must never be used.
        try {
            sinks.push_back(std::make_shared<spdlog::sinks::null_sink_mt>());
        } catch (const std::exception&) {
            // Nothing can be done; the log calls check the logger.
        }
    }

    try {
        auto logger = std::make_shared<spdlog::logger>("meowsec", sinks.begin(), sinks.end());
        logger->set_level(parseLevel(settings.level));
        logger->flush_on(spdlog::level::warn);
        logger->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%l] %v");
        spdlog::set_default_logger(logger);
        logger_ = std::move(logger);
    } catch (const std::exception& error) {
        errorMessage_ = std::string("the logger could not be created: ") + error.what();
        logger_.reset();
        // The default logger of spdlog writes to stdout. It is replaced by a
        // logger without a sink, so that stdout stays clean.
        try {
            std::vector<spdlog::sink_ptr> empty;
            auto logger = std::make_shared<spdlog::logger>("meowsec", empty.begin(), empty.end());
            spdlog::set_default_logger(logger);
            logger_ = std::move(logger);
        } catch (const std::exception&) {
            logger_.reset();
        }
    }
}

void shutdown() {
    const std::lock_guard<std::mutex> lock(mutex());
    if (!initialized_) {
        return;
    }
    try {
        if (logger_ != nullptr) {
            logger_->flush();
        }
        spdlog::shutdown();
    } catch (const std::exception&) {
        // The shutdown of the logger never fails the command.
    }
    logger_.reset();
    initialized_ = false;
}

bool initialized() {
    const std::lock_guard<std::mutex> lock(mutex());
    return initialized_;
}

const LogSettings& settings() {
    return activeSettings_;
}

std::string errorMessage() {
    const std::lock_guard<std::mutex> lock(errorMutex());
    return errorMessage_;
}

namespace {

void write(spdlog::level::level_enum level, std::string_view message) {
    try {
        auto logger = spdlog::default_logger();
        if (logger == nullptr) {
            return;
        }
        logger->log(level, message);
    } catch (const std::exception&) {
        // A failure of the log must never stop the analysis.
    } catch (...) {
    }
}

} // namespace

void trace(std::string_view message) { write(spdlog::level::trace, message); }
void debug(std::string_view message) { write(spdlog::level::debug, message); }
void info(std::string_view message) { write(spdlog::level::info, message); }
void warn(std::string_view message) { write(spdlog::level::warn, message); }
void error(std::string_view message) { write(spdlog::level::err, message); }

} // namespace meowsec::logging
