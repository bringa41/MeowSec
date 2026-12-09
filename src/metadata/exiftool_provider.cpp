// ExifTool based metadata provider.
//
// ExifTool is invoked without a shell, with a hard timeout and with a read
// only argument set. The file itself is never modified.
#include "meowsec/metadata_extractor.hpp"

#include "meowsec/dependency_registry.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <chrono>
#include <filesystem>

namespace meowsec {

namespace {

class ExifToolProvider final : public IMetadataProvider {
public:
    explicit ExifToolProvider(std::filesystem::path executable) : executable_(std::move(executable)) {}

    [[nodiscard]] std::string name() const override { return "exiftool"; }

    [[nodiscard]] bool available() const override {
        return std::filesystem::is_regular_file(executable_);
    }

    [[nodiscard]] std::string statusText() const override {
        return "exiftool (" + text::pathToUtf8(executable_) + ")";
    }

    [[nodiscard]] MetadataBundle extract(const std::filesystem::path& file) override {
        MetadataBundle bundle;
        bundle.provider = "exiftool";

        if (!available()) {
            bundle.notes.emplace_back("exiftool is not available");
            return bundle;
        }

        // -j: JSON output, -n: no print conversion, -a: allow duplicates,
        // -u: unknown tags, -api QuickTimeUTC: stable timestamps.
        const std::vector<std::string> arguments = {"-j", "-n", "-a", "-u", "-charset", "filename=utf8",
                                                    text::pathToUtf8(file)};
        const ProcessResult result = runProcess(executable_, arguments, std::chrono::seconds(30));

        if (!result.started) {
            bundle.notes.emplace_back("exiftool could not be started: " + result.errorMessage);
            return bundle;
        }
        if (result.timedOut) {
            bundle.notes.emplace_back("exiftool timed out while reading the file");
            return bundle;
        }
        if (result.exitCode != 0 && result.stdoutText.empty()) {
            bundle.notes.emplace_back("exiftool exited with code " + std::to_string(result.exitCode) + ": " +
                                       text::trim(result.stderrText));
            return bundle;
        }

        auto parsed = json::parse(result.stdoutText);
        if (!parsed.has_value()) {
            bundle.notes.emplace_back("exiftool output could not be parsed as JSON: " + parsed.error().what());
            return bundle;
        }

        json::Value fields = json::Value::object();
        if (parsed->is_array() && !parsed->empty()) {
            const json::Value& entry = parsed->front();
            if (entry.is_object()) {
                for (auto item = entry.begin(); item != entry.end(); ++item) {
                    if (item.key() == "SourceFile") {
                        continue;
                    }
                    if (item.value().is_array() && item.value().empty()) {
                        continue;
                    }
                    fields[item.key()] = item.value();
                }
            }
        } else if (parsed->is_object()) {
            for (auto item = parsed->begin(); item != parsed->end(); ++item) {
                if (item.key() == "SourceFile") {
                    continue;
                }
                fields[item.key()] = item.value();
            }
        }

        // ExifTool reports problems as an "Error" tag.
        if (const json::Value* error = json::find(fields, "Error")) {
            bundle.notes.emplace_back("exiftool reported: " + json::asString(*error));
            fields["Error"] = *error;
        }

        bundle.fields = std::move(fields);
        bundle.extracted = true;
        return bundle;
    }

private:
    std::filesystem::path executable_;
};

} // namespace

std::unique_ptr<IMetadataProvider> createExifToolProvider() {
    const auto path = DependencyRegistry::instance().exiftoolPath();
    if (!path.has_value()) {
        return nullptr;
    }
    return std::make_unique<ExifToolProvider>(*path);
}

} // namespace meowsec
