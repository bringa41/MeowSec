// Standalone Qt-free C++ verification harness for the decision logic of
// docs/qt_examples/meowsec_client.h and examples 01..10 (phase M16).
//
// Because Qt 6 is not installed in the backend build environment, the Qt
// examples themselves are source-reviewed while their exact exit-code
// classification, defensive JSON parsing, document_type dispatch, and
// completeness logic are compiled and executed here against live meowsec.exe
// JSON outputs.
#include "test_framework.hpp"

#include "meowsec/json.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

using meowsec::json::Value;

// Exact Qt-free mirror of meowsec::Outcome and Client::classify() in
// docs/qt_examples/meowsec_client.h.
enum class ClientOutcome {
    Ok,
    UsageError,
    TargetError,
    PartialSuccess,
    OutputError,
    VerificationFailed,
    InternalError,
    LaunchFailed,
    DeploymentFailure,
    Timeout,
    InvalidOutput
};

ClientOutcome classifyExitCode(int exitCode) {
    switch (exitCode) {
    case 0: return ClientOutcome::Ok;
    case 1: return ClientOutcome::InternalError;
    case 2: return ClientOutcome::UsageError;
    case 3: return ClientOutcome::TargetError;
    case 4: return ClientOutcome::PartialSuccess;
    case 5: return ClientOutcome::OutputError;
    case 6: return ClientOutcome::VerificationFailed;
    default: return ClientOutcome::DeploymentFailure;
    }
}

struct ScanCounts {
    long long analysed{0};
    long long failed{0};
    long long partial{0};
    bool truncated{false};
    bool complete() const { return failed == 0 && partial == 0; }
};

ScanCounts readScanCounts(const Value& doc) {
    ScanCounts c;
    if (const Value* summary = meowsec::json::find(doc, "summary"); summary && summary->is_object()) {
        if (const Value* v = meowsec::json::find(*summary, "files_analyzed")) c.analysed = meowsec::json::asInteger(*v);
        if (const Value* v = meowsec::json::find(*summary, "files_failed")) c.failed = meowsec::json::asInteger(*v);
        if (const Value* v = meowsec::json::find(*summary, "files_partial")) c.partial = meowsec::json::asInteger(*v);
    }
    if (const Value* t = meowsec::json::find(doc, "truncated")) {
        c.truncated = meowsec::json::asBoolean(*t);
    }
    return c;
}

// Mirrors document_type routing across examples 02, 04, 06, 08, 09, 10.
std::string classifyDocumentFamily(const Value& doc) {
    if (const Value* dt = meowsec::json::find(doc, "document_type"); dt && dt->is_string()) {
        return meowsec::json::asString(*dt);
    }
    if (meowsec::json::find(doc, "results") != nullptr) {
        return "meowsec-analysis";
    }
    return "unknown";
}

// Mirrors defensive format_extraction reader in example_06_format_inspection.cpp
// covering libarchive, qpdf, and mediainfo.
struct FormatInspectionSummary {
    bool present{false};
    std::string engine;
    std::string status;
    std::string detailKind; // "archive" | "pdf" | "media" | "none" | "unknown"
    long long primaryCount{0};
};

FormatInspectionSummary readFormatInspection(const Value& fileEntry) {
    FormatInspectionSummary s;
    const Value* fe = meowsec::json::find(fileEntry, "format_extraction");
    if (fe == nullptr || !fe->is_object()) {
        return s;
    }
    s.present = true;
    if (const Value* e = meowsec::json::find(*fe, "engine")) s.engine = meowsec::json::asString(*e);
    if (const Value* st = meowsec::json::find(*fe, "status")) s.status = meowsec::json::asString(*st);

    const Value* res = meowsec::json::find(*fe, "result");
    if (res == nullptr || !res->is_object()) {
        s.detailKind = "none";
        return s;
    }
    if (s.engine == "libarchive") {
        s.detailKind = "archive";
        if (const Value* n = meowsec::json::find(*res, "entry_count")) s.primaryCount = meowsec::json::asInteger(*n);
    } else if (s.engine == "qpdf") {
        s.detailKind = "pdf";
        if (const Value* n = meowsec::json::find(*res, "page_count")) s.primaryCount = meowsec::json::asInteger(*n);
    } else if (s.engine == "mediainfo") {
        s.detailKind = "media";
        long long total = 0;
        if (const Value* v = meowsec::json::find(*res, "video_streams"); v && v->is_array()) {
            total += static_cast<long long>(v->size());
        }
        if (const Value* a = meowsec::json::find(*res, "audio_streams"); a && a->is_array()) {
            total += static_cast<long long>(a->size());
        }
        if (const Value* t = meowsec::json::find(*res, "text_streams"); t && t->is_array()) {
            total += static_cast<long long>(t->size());
        }
        s.primaryCount = total;
    } else {
        s.detailKind = "unknown";
    }
    return s;
}

// Mirrors example_08_content_analysis.cpp defensive reader.
struct ContentSummary {
    std::string family;
    std::string status;
    bool truncatedOrSampled{false};
    long long count{0};
};

ContentSummary readContentDocument(const Value& doc) {
    ContentSummary s;
    s.family = classifyDocumentFamily(doc);
    if (const Value* st = meowsec::json::find(doc, "status")) s.status = meowsec::json::asString(*st);
    if (s.family == "meowsec-strings") {
        if (const Value* t = meowsec::json::find(doc, "truncated")) s.truncatedOrSampled = meowsec::json::asBoolean(*t);
        if (const Value* arr = meowsec::json::find(doc, "strings"); arr && arr->is_array()) {
            s.count = static_cast<long long>(arr->size());
        }
    } else if (s.family == "meowsec-entropy") {
        if (const Value* sp = meowsec::json::find(doc, "sampled")) s.truncatedOrSampled = meowsec::json::asBoolean(*sp);
        if (const Value* arr = meowsec::json::find(doc, "blocks"); arr && arr->is_array()) {
            s.count = static_cast<long long>(arr->size());
        }
    }
    return s;
}

// Mirrors example_09_pe_inspection.cpp defensive reader.
struct PeSummary {
    std::string status;
    bool isPeResult{false};
    std::string format;
    long long sectionCount{0};
    long long anomalyCount{0};
};

PeSummary readPeDocument(const Value& doc) {
    PeSummary s;
    if (const Value* st = meowsec::json::find(doc, "status")) s.status = meowsec::json::asString(*st);
    s.isPeResult = (s.status == "ok" || s.status == "partial" || s.status == "tool-unavailable");
    if (const Value* oh = meowsec::json::find(doc, "optional_header"); oh && oh->is_object()) {
        if (const Value* fmt = meowsec::json::find(*oh, "format")) s.format = meowsec::json::asString(*fmt);
    }
    if (const Value* sec = meowsec::json::find(doc, "sections"); sec && sec->is_object()) {
        if (const Value* cnt = meowsec::json::find(*sec, "count")) s.sectionCount = meowsec::json::asInteger(*cnt);
    }
    if (const Value* anom = meowsec::json::find(doc, "anomalies"); anom && anom->is_array()) {
        s.anomalyCount = static_cast<long long>(anom->size());
    }
    return s;
}

// Mirrors example_10_carving.cpp defensive reader.
struct CarveSummary {
    std::string status;
    bool exportRequested{false};
    long long candidatesTotal{0};
    long long candidatesValid{0};
    long long exportsSucceeded{0};
    long long exportsFailed{0};
    bool hasCollision{false};
};

CarveSummary readCarveDocument(const Value& doc) {
    CarveSummary s;
    if (const Value* st = meowsec::json::find(doc, "status")) s.status = meowsec::json::asString(*st);
    if (const Value* opts = meowsec::json::find(doc, "options"); opts && opts->is_object()) {
        if (const Value* er = meowsec::json::find(*opts, "export_requested")) {
            s.exportRequested = meowsec::json::asBoolean(*er);
        }
    }
    if (const Value* sum = meowsec::json::find(doc, "summary"); sum && sum->is_object()) {
        if (const Value* v = meowsec::json::find(*sum, "candidates_total")) s.candidatesTotal = meowsec::json::asInteger(*v);
        if (const Value* v = meowsec::json::find(*sum, "candidates_valid")) s.candidatesValid = meowsec::json::asInteger(*v);
        if (const Value* v = meowsec::json::find(*sum, "exports_succeeded")) s.exportsSucceeded = meowsec::json::asInteger(*v);
        if (const Value* v = meowsec::json::find(*sum, "exports_failed")) s.exportsFailed = meowsec::json::asInteger(*v);
    }
    if (const Value* exps = meowsec::json::find(doc, "exports"); exps && exps->is_array()) {
        for (const auto& entry : *exps) {
            if (const Value* st = meowsec::json::find(entry, "status");
                st && meowsec::json::asString(*st) == "already-exists") {
                s.hasCollision = true;
            }
        }
    }
    return s;
}

meowsec::ProcessResult runMeowsec(const std::vector<std::string>& args) {
    meowsec::ProcessOptions opts;
    opts.separateErrorStream = true;
    return meowsec::runProcess(std::filesystem::path(MEOWSEC_EXE_PATH), args,
                               std::chrono::milliseconds(15000), opts);
}

void writeFileBytes(const std::filesystem::path& path, const std::vector<unsigned char>& data) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    stream.close();
}

std::vector<unsigned char> makeMinimalWav() {
    const std::uint32_t dataSize = 4410u * 4u; // 0.1 s stereo 16-bit 44.1 kHz PCM
    const std::uint32_t riffSize = 4u + 24u + 8u + dataSize;
    std::vector<unsigned char> wav;
    auto pushStr = [&](const char* s) { wav.insert(wav.end(), s, s + 4); };
    auto pushU16 = [&](std::uint16_t v) {
        wav.push_back(static_cast<unsigned char>(v & 0xFFu));
        wav.push_back(static_cast<unsigned char>((v >> 8) & 0xFFu));
    };
    auto pushU32 = [&](std::uint32_t v) {
        wav.push_back(static_cast<unsigned char>(v & 0xFFu));
        wav.push_back(static_cast<unsigned char>((v >> 8) & 0xFFu));
        wav.push_back(static_cast<unsigned char>((v >> 16) & 0xFFu));
        wav.push_back(static_cast<unsigned char>((v >> 24) & 0xFFu));
    };
    pushStr("RIFF");
    pushU32(riffSize);
    pushStr("WAVE");
    pushStr("fmt ");
    pushU32(16u);
    pushU16(1u);     // PCM
    pushU16(2u);     // stereo
    pushU32(44100u); // sample rate
    pushU32(44100u * 4u);
    pushU16(4u);
    pushU16(16u);
    pushStr("data");
    pushU32(dataSize);
    wav.insert(wav.end(), dataSize, 0x00u);
    return wav;
}

} // namespace

int main() {
    // 1. Exit code classification parity with meowsec_client.h (examples 01 & 05)
    CHECK(classifyExitCode(0) == ClientOutcome::Ok);
    CHECK(classifyExitCode(1) == ClientOutcome::InternalError);
    CHECK(classifyExitCode(2) == ClientOutcome::UsageError);
    CHECK(classifyExitCode(3) == ClientOutcome::TargetError);
    CHECK(classifyExitCode(4) == ClientOutcome::PartialSuccess);
    CHECK(classifyExitCode(5) == ClientOutcome::OutputError);
    CHECK(classifyExitCode(6) == ClientOutcome::VerificationFailed);
    CHECK(classifyExitCode(static_cast<int>(0xC0000135u)) == ClientOutcome::DeploymentFailure);

    const std::filesystem::path tempRoot =
        std::filesystem::temp_directory_path() / "meowsec-test-qt-decision";
    std::error_code ec;
    std::filesystem::remove_all(tempRoot, ec);
    std::filesystem::create_directories(tempRoot);
    const std::string historyDb = meowsec::text::pathToUtf8(tempRoot / "qt-history.db");

    // 2. Live MediaInfo WAV analysis -> example_06_format_inspection decision logic
    {
        const std::filesystem::path wavPath = tempRoot / "sample.wav";
        writeFileBytes(wavPath, makeMinimalWav());
        const auto run = runMeowsec({"analyze", meowsec::text::pathToUtf8(wavPath), "--compact",
                                     "--history-db", historyDb});
        CHECK(classifyExitCode(run.exitCode) == ClientOutcome::Ok);
        const auto parsed = meowsec::json::parse(run.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(classifyDocumentFamily(*parsed), std::string("meowsec-analysis"));
            const auto counts = readScanCounts(*parsed);
            CHECK_EQ(counts.analysed, 1LL);
            CHECK(counts.complete());
            const auto fe = readFormatInspection(parsed->at("results")[0]);
            CHECK(fe.present);
            CHECK_EQ(fe.engine, std::string("mediainfo"));
            CHECK_EQ(fe.status, std::string("ok"));
            CHECK_EQ(fe.detailKind, std::string("media"));
            CHECK(fe.primaryCount >= 1LL);
        }
    }

    // 3. Live strings & entropy -> example_08_content_analysis decision logic
    {
        const std::filesystem::path txtPath = tempRoot / "notes.txt";
        const std::string text = "MeowSec Qt Integration Verification String 12345\n";
        writeFileBytes(txtPath, std::vector<unsigned char>(text.begin(), text.end()));

        const auto strRun = runMeowsec({"strings", meowsec::text::pathToUtf8(txtPath), "--compact",
                                        "--history-db", historyDb});
        CHECK(classifyExitCode(strRun.exitCode) == ClientOutcome::Ok);
        const auto strDoc = meowsec::json::parse(strRun.stdoutText);
        CHECK(strDoc.has_value());
        if (strDoc.has_value()) {
            const auto summary = readContentDocument(*strDoc);
            CHECK_EQ(summary.family, std::string("meowsec-strings"));
            CHECK_EQ(summary.status, std::string("ok"));
            CHECK(!summary.truncatedOrSampled);
            CHECK(summary.count >= 1LL);
        }

        const auto entRun = runMeowsec({"entropy", meowsec::text::pathToUtf8(txtPath), "--compact",
                                        "--history-db", historyDb});
        CHECK(classifyExitCode(entRun.exitCode) == ClientOutcome::Ok);
        const auto entDoc = meowsec::json::parse(entRun.stdoutText);
        CHECK(entDoc.has_value());
        if (entDoc.has_value()) {
            const auto summary = readContentDocument(*entDoc);
            CHECK_EQ(summary.family, std::string("meowsec-entropy"));
            CHECK_EQ(summary.status, std::string("ok"));
            CHECK(!summary.truncatedOrSampled);
            CHECK_EQ(summary.count, 1LL);
        }
    }

    // 4. Live PE inspection -> example_09_pe_inspection decision logic (real PE + non-PE)
    {
        const auto peRun = runMeowsec({"pe", MEOWSEC_EXE_PATH, "--compact", "--history-db", historyDb});
        CHECK(classifyExitCode(peRun.exitCode) == ClientOutcome::Ok);
        const auto peDoc = meowsec::json::parse(peRun.stdoutText);
        CHECK(peDoc.has_value());
        if (peDoc.has_value()) {
            CHECK_EQ(classifyDocumentFamily(*peDoc), std::string("meowsec-pe"));
            const auto summary = readPeDocument(*peDoc);
            CHECK(summary.isPeResult);
            CHECK_EQ(summary.format, std::string("PE32+"));
            CHECK(summary.sectionCount >= 1LL);
        }

        const std::filesystem::path nonPe = tempRoot / "notes.txt";
        const auto nonPeRun = runMeowsec({"pe", meowsec::text::pathToUtf8(nonPe), "--compact",
                                          "--history-db", historyDb});
        CHECK(classifyExitCode(nonPeRun.exitCode) == ClientOutcome::Ok);
        const auto nonPeDoc = meowsec::json::parse(nonPeRun.stdoutText);
        CHECK(nonPeDoc.has_value());
        if (nonPeDoc.has_value()) {
            const auto summary = readPeDocument(*nonPeDoc);
            CHECK_EQ(summary.status, std::string("unsupported"));
            CHECK(!summary.isPeResult);
        }
    }

    // 5. Live carving (scan-only, export, collision) -> example_10_carving decision logic
    {
        const std::filesystem::path carrier = tempRoot / "carrier.bin";
        const std::string payload = "HEADER_%PDF-1.4\n1 0 obj\n<<>>\nendobj\nstartxref\n9\n%%EOF\nTAIL";
        writeFileBytes(carrier, std::vector<unsigned char>(payload.begin(), payload.end()));
        const std::filesystem::path exportDir = tempRoot / "carve_out";

        // Scan-only
        const auto scanRun = runMeowsec({"carve", meowsec::text::pathToUtf8(carrier), "--compact",
                                         "--history-db", historyDb});
        CHECK(classifyExitCode(scanRun.exitCode) == ClientOutcome::Ok);
        const auto scanDoc = meowsec::json::parse(scanRun.stdoutText);
        CHECK(scanDoc.has_value());
        if (scanDoc.has_value()) {
            CHECK_EQ(classifyDocumentFamily(*scanDoc), std::string("meowsec-carving"));
            const auto summary = readCarveDocument(*scanDoc);
            CHECK_EQ(summary.status, std::string("ok"));
            CHECK(!summary.exportRequested);
            CHECK_EQ(summary.candidatesValid, 1LL);
            CHECK_EQ(summary.exportsSucceeded, 0LL);
        }

        // Export into explicit output-dir
        const auto expRun = runMeowsec({"carve", meowsec::text::pathToUtf8(carrier), "--export-all",
                                        "--output-dir", meowsec::text::pathToUtf8(exportDir),
                                        "--compact", "--history-db", historyDb});
        CHECK(classifyExitCode(expRun.exitCode) == ClientOutcome::Ok);
        const auto expDoc = meowsec::json::parse(expRun.stdoutText);
        CHECK(expDoc.has_value());
        if (expDoc.has_value()) {
            const auto summary = readCarveDocument(*expDoc);
            CHECK(summary.exportRequested);
            CHECK_EQ(summary.exportsSucceeded, 1LL);
            CHECK_EQ(summary.exportsFailed, 0LL);
            CHECK(!summary.hasCollision);
        }

        // Second export triggers non-overwrite collision -> exit 4 + already-exists
        const auto colRun = runMeowsec({"carve", meowsec::text::pathToUtf8(carrier), "--export-all",
                                        "--output-dir", meowsec::text::pathToUtf8(exportDir),
                                        "--compact", "--history-db", historyDb});
        CHECK(classifyExitCode(colRun.exitCode) == ClientOutcome::PartialSuccess);
        const auto colDoc = meowsec::json::parse(colRun.stdoutText);
        CHECK(colDoc.has_value());
        if (colDoc.has_value()) {
            const auto summary = readCarveDocument(*colDoc);
            CHECK_EQ(summary.status, std::string("partial"));
            CHECK_EQ(summary.exportsFailed, 1LL);
            CHECK(summary.hasCollision);
        }
    }

    // 6. Defensive parsing: schema 1.0 report, unknown fields, unknown engine/status
    {
        const auto schema10 = meowsec::json::parse(
            R"({"schema_version":"1.0","results":[{"status":"ok"}],"summary":{"files_analyzed":1,"files_failed":0,"files_partial":0},"future_field":123})");
        CHECK(schema10.has_value());
        if (schema10.has_value()) {
            CHECK_EQ(classifyDocumentFamily(*schema10), std::string("meowsec-analysis"));
            CHECK(readScanCounts(*schema10).complete());
            CHECK(!readFormatInspection(schema10->at("results")[0]).present);
        }

        const auto futureEngine = meowsec::json::parse(
            R"({"format_extraction":{"engine":"future-engine","status":"something-new","result":{"x":1}}})");
        CHECK(futureEngine.has_value());
        if (futureEngine.has_value()) {
            const auto fe = readFormatInspection(*futureEngine);
            CHECK(fe.present);
            CHECK_EQ(fe.engine, std::string("future-engine"));
            CHECK_EQ(fe.status, std::string("something-new"));
            CHECK_EQ(fe.detailKind, std::string("unknown"));
        }
    }

    std::filesystem::remove_all(tempRoot, ec);
    return meowtest::summary("test_qt_decision_logic");
}
