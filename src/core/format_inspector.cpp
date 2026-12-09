// The shared part of the optional format inspection: the status names and the
// JSON projection of a result.
//
// The projection is the shape of the "format_extraction" object of the report
// contract. It is produced here so that every engine has exactly one
// serialisation, and it is deliberately additive: it never changes an
// existing field of the report.
#include "meowsec/format_inspector.hpp"

namespace meowsec {

std::string toString(FormatExtractionStatus status) {
    switch (status) {
    case FormatExtractionStatus::Ok: return "ok";
    case FormatExtractionStatus::Partial: return "partial";
    case FormatExtractionStatus::Unsupported: return "unsupported";
    case FormatExtractionStatus::Malformed: return "malformed";
    case FormatExtractionStatus::SizeLimitExceeded: return "size-limit-exceeded";
    case FormatExtractionStatus::TimedOut: return "timeout";
    case FormatExtractionStatus::ToolUnavailable: return "tool-unavailable";
    case FormatExtractionStatus::Failed: return "failed";
    }
    return "failed";
}

json::Value formatExtractionToJson(const FormatExtractionResult& result) {
    json::Value object = json::Value::object();
    object["status"] = toString(result.status);
    object["engine"] = result.engine;
    // An empty version means that the version of the engine is not known;
    // it is never replaced by a guess.
    object["engine_version"] = result.engineVersion.empty() ? json::Value() : json::Value(result.engineVersion);
    // The result of the engine. It is null when the engine produced nothing:
    // an empty object would suggest that there was a result without content.
    const bool hasResult = !result.details.is_object() || !result.details.empty();
    object["result"] = hasResult ? result.details : json::Value();
    // The errors are plain strings, like the notes of the other reports. The
    // code of the error is the prefix of the string, so that a consumer can
    // still react on it without a second structure.
    json::Value errors = json::Value::array();
    for (const FormatExtractionError& error : result.errors) {
        if (error.code.empty()) {
            errors.push_back(error.message);
        } else if (error.message.empty()) {
            errors.push_back(error.code);
        } else {
            errors.push_back(error.code + ": " + error.message);
        }
    }
    object["errors"] = std::move(errors);
    json::Value notes = json::Value::array();
    for (const std::string& note : result.notes) {
        notes.push_back(note);
    }
    object["notes"] = std::move(notes);
    return object;
}

} // namespace meowsec
