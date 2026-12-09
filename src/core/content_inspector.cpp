#include "meowsec/content_inspector.hpp"

namespace meowsec {

// The status of a content inspection. The words are the ones of the released
// reports, so that a consumer reads the same vocabulary everywhere.
std::string toString(ContentInspectionStatus status) {
    switch (status) {
    case ContentInspectionStatus::Ok: return "ok";
    case ContentInspectionStatus::Partial: return "partial";
    case ContentInspectionStatus::SizeLimitExceeded: return "size-limit-exceeded";
    case ContentInspectionStatus::Failed: return "failed";
    }
    return "unknown";
}

} // namespace meowsec
