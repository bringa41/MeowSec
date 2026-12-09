// Tests of the JSON module (nlohmann/json with the ordered_json value type).
#include "test_framework.hpp"

#include "meowsec/json.hpp"

#include <string>
#include <vector>

using meowsec::json::Value;

int main() {
    // Parsing a simple object.
    const auto parsed =
        meowsec::json::parse(R"({"name":"sample","size":42,"ratio":0.5,"ok":true,"list":[1,2,3]})");
    CHECK(parsed.has_value());
    if (parsed.has_value()) {
        CHECK(parsed->is_object());
        CHECK_EQ(meowsec::json::asString(parsed->at("name")), std::string("sample"));
        CHECK_EQ(meowsec::json::asInteger(parsed->at("size")), 42LL);
        CHECK_EQ(meowsec::json::asNumber(parsed->at("ratio")), 0.5);
        CHECK_EQ(meowsec::json::asBoolean(parsed->at("ok")), true);
        CHECK_EQ(parsed->at("list").size(), static_cast<std::size_t>(3));
        CHECK(meowsec::json::find(*parsed, "missing") == nullptr);
        CHECK_EQ(meowsec::json::asString(meowsec::json::at(*parsed, "missing")), std::string());
    }

    // Escapes and unicode.
    const auto escaped = meowsec::json::parse(R"({"text":"line1\nline2 \"quoted\" \u00e4"})");
    CHECK(escaped.has_value());
    if (escaped.has_value()) {
        const std::string text = meowsec::json::asString(escaped->at("text"));
        CHECK(text.find('\n') != std::string::npos);
        CHECK(text.find("\"quoted\"") != std::string::npos);
        // The escape sequence became the UTF-8 encoding of U+00E4.
        CHECK(text.find("\u00e4") != std::string::npos);
    }

    // Unicode survives a round trip unchanged (the output is not escaped to
    // \uXXXX, the raw UTF-8 is written).
    {
        const std::string unicode = "M\u00fcnchen \u4e2d\u6587 \U0001F600";
        Value value = Value::object();
        value["text"] = unicode;
        const std::string dumped = value.dump();
        CHECK(dumped.find(unicode) != std::string::npos);
        const auto roundTrip = meowsec::json::parse(dumped);
        CHECK(roundTrip.has_value());
        if (roundTrip.has_value()) {
            CHECK_EQ(meowsec::json::asString(roundTrip->at("text")), unicode);
        }
    }

    // Every control character is escaped, the quotation mark and the
    // backslash as well.
    {
        Value value = Value::object();
        value["control"] = std::string("a\x01\x1f b");
        value["quote"] = std::string("say \"hi\"");
        value["backslash"] = std::string("C:\\path\\to");
        value["tab"] = std::string("a\tb\nc");
        const std::string dumped = value.dump();
        CHECK(dumped.find("\\u0001") != std::string::npos);
        CHECK(dumped.find("\\u001f") != std::string::npos);
        CHECK(dumped.find("\\\"hi\\\"") != std::string::npos);
        CHECK(dumped.find("C:\\\\path\\\\to") != std::string::npos);
        CHECK(dumped.find("\\t") != std::string::npos);
        CHECK(dumped.find("\\n") != std::string::npos);

        const auto roundTrip = meowsec::json::parse(dumped);
        CHECK(roundTrip.has_value());
        if (roundTrip.has_value()) {
            CHECK_EQ(meowsec::json::asString(roundTrip->at("control")), std::string("a\x01\x1f b"));
            CHECK_EQ(meowsec::json::asString(roundTrip->at("quote")), std::string("say \"hi\""));
            CHECK_EQ(meowsec::json::asString(roundTrip->at("backslash")), std::string("C:\\path\\to"));
        }
    }

    // Null values.
    {
        Value value = Value::object();
        value["nothing"] = nullptr;
        value["text"] = "present";
        const std::string dumped = value.dump();
        // The compact format has no space after the colon.
        CHECK(dumped.find("\"nothing\":null") != std::string::npos);
        const auto roundTrip = meowsec::json::parse(dumped);
        CHECK(roundTrip.has_value());
        if (roundTrip.has_value()) {
            CHECK(roundTrip->at("nothing").is_null());
            CHECK_EQ(meowsec::json::asString(roundTrip->at("nothing")), std::string());
            CHECK_EQ(meowsec::json::asInteger(roundTrip->at("nothing")), 0LL);
            CHECK_EQ(meowsec::json::asBoolean(roundTrip->at("nothing")), false);
        }
    }

    // Arrays, including the empty ones.
    {
        Value value = Value::object();
        Value list = Value::array();
        list.push_back(1);
        list.push_back("two");
        list.push_back(nullptr);
        Value nested = Value::object();
        nested["key"] = "value";
        list.push_back(std::move(nested));
        value["list"] = std::move(list);
        value["empty"] = Value::array();
        value["emptyObject"] = Value::object();

        const std::string dumped = value.dump();
        CHECK(dumped.find("\"empty\":[]") != std::string::npos);
        CHECK(dumped.find("\"emptyObject\":{}") != std::string::npos);

        const auto roundTrip = meowsec::json::parse(dumped);
        CHECK(roundTrip.has_value());
        if (roundTrip.has_value()) {
            CHECK_EQ(roundTrip->at("list").size(), static_cast<std::size_t>(4));
            CHECK(roundTrip->at("list")[2].is_null());
            CHECK_EQ(meowsec::json::asString(roundTrip->at("list")[3].at("key")), std::string("value"));
            CHECK(roundTrip->at("empty").empty());
        }
    }

    // Nested objects.
    {
        // A custom delimiter, the document itself contains brackets.
        const auto nested = meowsec::json::parse(R"json({"a":{"b":{"c":{"d":[1,{"e":true}]}}}})json");
        CHECK(nested.has_value());
        if (nested.has_value()) {
            CHECK(nested->at("a").at("b").at("c").at("d").size() == 2);
            CHECK_EQ(meowsec::json::asBoolean(nested->at("a").at("b").at("c").at("d")[1].at("e")), true);
        }
    }

    // The accessors never throw, they return the fallback.
    {
        const Value notAnObject = Value::array();
        CHECK(meowsec::json::find(notAnObject, "key") == nullptr);
        CHECK_EQ(meowsec::json::asString(notAnObject, "fallback"), std::string("fallback"));
        CHECK_EQ(meowsec::json::asInteger(notAnObject, 7), 7LL);
        CHECK_EQ(meowsec::json::asNumber(notAnObject, 1.5), 1.5);
        CHECK_EQ(meowsec::json::asBoolean(notAnObject, true), true);
    }

    // Broken input must fail instead of returning garbage.
    CHECK(!meowsec::json::parse("{").has_value());
    CHECK(!meowsec::json::parse("{\"a\":}").has_value());
    CHECK(!meowsec::json::parse("").has_value());
    CHECK(!meowsec::json::parse("[1,2").has_value());
    CHECK(!meowsec::json::parse("{\"a\":1} trailing").has_value());
    CHECK(!meowsec::json::parse("{'a':1}").has_value());
    CHECK(!meowsec::json::parse("nul").has_value());
    CHECK(!meowsec::json::parse("\"unterminated").has_value());
    CHECK(!meowsec::json::parse("{\"a\":1,}").has_value());

    // The error carries the position of the problem.
    {
        const auto broken = meowsec::json::parse("{\"key\": tru}");
        CHECK(!broken.has_value());
        if (!broken.has_value()) {
            CHECK(!broken.error().message.empty());
            CHECK(!broken.error().what().empty());
        }
    }

    // A deeply nested document is refused instead of exhausting the stack.
    {
        std::string deep;
        for (int index = 0; index < 500; ++index) {
            deep += "[";
        }
        for (int index = 0; index < 500; ++index) {
            deep += "]";
        }
        CHECK(!meowsec::json::parse(deep).has_value());
    }

    // Round trip.
    Value value = Value::object();
    value["string"] = "text";
    value["number"] = 7;
    value["flag"] = false;
    Value array = Value::array();
    array.push_back(1);
    array.push_back("two");
    value["array"] = std::move(array);

    const std::string dumped = value.dump();
    const auto roundTrip = meowsec::json::parse(dumped);
    CHECK(roundTrip.has_value());
    if (roundTrip.has_value()) {
        CHECK_EQ(meowsec::json::asString(roundTrip->at("string")), std::string("text"));
        CHECK_EQ(meowsec::json::asInteger(roundTrip->at("number")), 7LL);
        CHECK_EQ(meowsec::json::asBoolean(roundTrip->at("flag")), false);
        CHECK_EQ(roundTrip->at("array").size(), static_cast<std::size_t>(2));
    }

    // Insertion order is preserved (deterministic reports).
    Value ordered = Value::object();
    ordered["z"] = 1;
    ordered["a"] = 2;
    CHECK(ordered.dump().find("\"z\"") < ordered.dump().find("\"a\""));

    // A large report: 20000 entries with a nested structure.
    {
        Value large = Value::object();
        Value results = Value::array();
        for (int index = 0; index < 20000; ++index) {
            Value entry = Value::object();
            entry["path"] = "C:\\Evidence\\file-" + std::to_string(index) + ".bin";
            entry["size_bytes"] = index;
            Value metadata = Value::object();
            metadata["provider"] = "builtin";
            metadata["note"] = "a metadata note for the entry";
            entry["metadata"] = std::move(metadata);
            results.push_back(std::move(entry));
        }
        large["results"] = std::move(results);
        const std::string serialized = large.dump(2);
        CHECK(serialized.size() > 1000000);
        const auto reparsed = meowsec::json::parse(serialized);
        CHECK(reparsed.has_value());
        if (reparsed.has_value()) {
            CHECK_EQ(reparsed->at("results").size(), static_cast<std::size_t>(20000));
            CHECK_EQ(meowsec::json::asInteger(reparsed->at("results")[19999].at("size_bytes")), 19999LL);
        }
    }

    // The escape helper produces the escaped content without the quotes.
    {
        const std::string escapedText = meowsec::json::escape("a\"b\\c\nd");
        CHECK_EQ(escapedText, std::string("a\\\"b\\\\c\\nd"));
        // The result is the escaped content: the quotes of the string itself
        // are not part of it, the escaped quotation mark is.
        CHECK(escapedText.front() != '"');
        CHECK(escapedText.back() != '"');
        CHECK(escapedText.find("\\\"") != std::string::npos);
    }

    return meowtest::summary("json");
}
