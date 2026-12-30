/++
    Zero-dependency offline utilities for inspecting binary portrait image headers
    and auditing public visual-search source URLs.

    Maintained by the $(LINK2 https://facelookup.net/, Face Lookup) team.
    All routines execute locally and evaluate technical file headers and URL structure only;
    similarity scores never confirm identity on their own.

    License: MIT
+/
module portrait_source_check;

import std.algorithm : canFind, startsWith;
import std.array : appender, join, split;
import std.conv : to;
import std.math : isNaN, isInfinity;
import std.string : indexOf, strip, toLower;

/// Thrown when an image header, URL, or match score fails validation.
class PortraitAuditException : Exception {
    this(string msg, string file = __FILE__, size_t line = __LINE__) @safe pure nothrow {
        super(msg, file, line);
    }
}

/// Binary image header metadata parsed without decoding full pixel buffers.
struct ImageHeader {
    /// Lowercase format name: `"png"`, `"jpeg"`, `"webp"`, or `"gif"`.
    string format;
    /// Pixel width (> 0).
    uint width;
    /// Pixel height (> 0).
    uint height;
}

/// Normalized public HTTP(S) destination URL and lowercase hostname.
struct NormalizedUrl {
    /// Canonicalized URL with common tracking query params and fragments stripped.
    string url;
    /// Lowercase public hostname.
    string host;
}

/// Verification state for a reverse visual-search candidate result.
enum MatchState {
    verifiable,
    sourceOnly,
    thumbnailOnly,
    unreachable
}

/// Input row representing one reverse visual-search match candidate.
struct MatchInput {
    /// Similarity score in `[0.0, 1.0]`.
    double similarity;
    /// Optional public destination URL.
    string sourceUrl;
    /// Whether a preview thumbnail is present.
    bool thumbnailOk = true;
    /// Optional HTTP status code (0 means unknown / not fetched).
    int httpStatus = 0;
}

/// Classified output for a visual-search match candidate.
struct AuditedMatch {
    MatchState state;
    double similarity;
    string normalizedUrl;
    string host;
    string note;
}

private uint readU16BE(const ubyte[] b, size_t off) @safe pure nothrow {
    return (cast(uint) b[off] << 8) | cast(uint) b[off + 1];
}

private uint readU16LE(const ubyte[] b, size_t off) @safe pure nothrow {
    return cast(uint) b[off] | (cast(uint) b[off + 1] << 8);
}

private uint readU32BE(const ubyte[] b, size_t off) @safe pure nothrow {
    return (cast(uint) b[off] << 24) |
           (cast(uint) b[off + 1] << 16) |
           (cast(uint) b[off + 2] << 8) |
           cast(uint) b[off + 3];
}

private uint readU32LE(const ubyte[] b, size_t off) @safe pure nothrow {
    return cast(uint) b[off] |
           (cast(uint) b[off + 1] << 8) |
           (cast(uint) b[off + 2] << 16) |
           (cast(uint) b[off + 3] << 24);
}

/++
    Parse image format and pixel dimensions from binary PNG, JPEG, WebP, or GIF header bytes.

    Throws: [PortraitAuditException] on empty, truncated, corrupt, or unsupported buffers.
+/
ImageHeader inspectImageHeader(const ubyte[] data) @safe pure {
    if (data.length == 0) {
        throw new PortraitAuditException("image byte buffer is empty");
    }

    // PNG
    static immutable ubyte[8] pngSig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    if (data.length >= 8 && data[0 .. 8] == pngSig) {
        if (data.length < 24 || data[12 .. 16] != cast(const ubyte[]) "IHDR") {
            throw new PortraitAuditException("truncated PNG header");
        }
        auto w = readU32BE(data, 16);
        auto h = readU32BE(data, 20);
        if (w == 0 || h == 0) {
            throw new PortraitAuditException("PNG dimensions must be positive");
        }
        return ImageHeader("png", w, h);
    }

    // GIF
    if (data.length >= 6 &&
        (data[0 .. 6] == cast(const ubyte[]) "GIF87a" || data[0 .. 6] == cast(const ubyte[]) "GIF89a")) {
        if (data.length < 10) {
            throw new PortraitAuditException("truncated GIF header");
        }
        auto w = readU16LE(data, 6);
        auto h = readU16LE(data, 8);
        if (w == 0 || h == 0) {
            throw new PortraitAuditException("GIF dimensions must be positive");
        }
        return ImageHeader("gif", w, h);
    }

    // WebP
    if (data.length >= 4 && data[0 .. 4] == cast(const ubyte[]) "RIFF") {
        if (data.length < 16 || data[8 .. 12] != cast(const ubyte[]) "WEBP") {
            throw new PortraitAuditException("truncated WebP header");
        }
        auto chunk = data[12 .. 16];
        if (chunk == cast(const ubyte[]) "VP8X") {
            if (data.length < 30) {
                throw new PortraitAuditException("truncated WebP VP8X header");
            }
            uint w = (cast(uint) data[24] | (cast(uint) data[25] << 8) | (cast(uint) data[26] << 16)) + 1;
            uint h = (cast(uint) data[27] | (cast(uint) data[28] << 8) | (cast(uint) data[29] << 16)) + 1;
            return ImageHeader("webp", w, h);
        }
        if (chunk == cast(const ubyte[]) "VP8 ") {
            if (data.length < 30 || data[23] != 0x9D || data[24] != 0x01 || data[25] != 0x2A) {
                throw new PortraitAuditException("truncated WebP VP8 header");
            }
            uint w = readU16LE(data, 26) & 0x3FFF;
            uint h = readU16LE(data, 28) & 0x3FFF;
            if (w == 0 || h == 0) {
                throw new PortraitAuditException("WebP VP8 dimensions must be positive");
            }
            return ImageHeader("webp", w, h);
        }
        if (chunk == cast(const ubyte[]) "VP8L") {
            if (data.length < 25 || data[20] != 0x2F) {
                throw new PortraitAuditException("truncated WebP VP8L header");
            }
            uint bits = readU32LE(data, 21);
            uint w = (bits & 0x3FFF) + 1;
            uint h = ((bits >> 14) & 0x3FFF) + 1;
            return ImageHeader("webp", w, h);
        }
        throw new PortraitAuditException("unsupported WebP chunk");
    }

    // JPEG
    if (data.length >= 2 && data[0] == 0xFF && data[1] == 0xD8) {
        size_t i = 2;
        while (i + 1 < data.length) {
            if (data[i] != 0xFF) {
                throw new PortraitAuditException("corrupt JPEG marker stream");
            }
            while (i < data.length && data[i] == 0xFF) i++;
            if (i >= data.length) break;
            ubyte marker = data[i++];
            if (marker == 0xD9 || marker == 0xDA) break;
            if ((marker >= 0xD0 && marker <= 0xD8) || marker == 0x01) continue;
            if (i + 2 > data.length) {
                throw new PortraitAuditException("truncated JPEG segment");
            }
            auto segLen = readU16BE(data, i);
            if (segLen < 2 || i + segLen > data.length) {
                throw new PortraitAuditException("truncated JPEG segment length");
            }
            if (marker == 0xC0 || marker == 0xC1 || marker == 0xC2 || marker == 0xC3 ||
                marker == 0xC5 || marker == 0xC6 || marker == 0xC7 ||
                marker == 0xC9 || marker == 0xCA || marker == 0xCB ||
                marker == 0xCD || marker == 0xCE || marker == 0xCF) {
                if (segLen < 7) {
                    throw new PortraitAuditException("truncated JPEG SOF segment");
                }
                auto h = readU16BE(data, i + 3);
                auto w = readU16BE(data, i + 5);
                if (w == 0 || h == 0) {
                    throw new PortraitAuditException("JPEG dimensions must be positive");
                }
                return ImageHeader("jpeg", w, h);
            }
            i += segLen;
        }
        throw new PortraitAuditException("truncated JPEG header without SOF marker");
    }

    throw new PortraitAuditException("unsupported or unrecognized image signature");
}

private bool isPrivateOrLocalHost(string host) @safe pure {
    auto h = host.toLower();
    while (h.length > 0 && h[$ - 1] == '.') {
        h = h[0 .. $ - 1];
    }
    if (h.length == 0 || h == "localhost" || h.startsWith("127.") ||
        h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.") ||
        h.startsWith("0.") || h == "::1" || h.startsWith("[")) {
        return true;
    }
    if (h.startsWith("172.")) {
        auto parts = h.split(".");
        if (parts.length == 4) {
            try {
                auto second = parts[1].to!int;
                if (second >= 16 && second <= 31) return true;
            } catch (Exception) {}
        }
    }
    if (h.length > 6 && h[$ - 6 .. $] == ".local") return true;
    return !h.canFind('.');
}

private static immutable string[] trackingKeys = [
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "ref"
];

/++
    Validate and normalize a public HTTP(S) URL by stripping common tracking parameters
    and fragments while rejecting private/local hosts and unsafe schemes.
+/
NormalizedUrl normalizePublicUrl(string rawUrl) @safe pure {
    auto s = rawUrl.strip();
    if (s.length == 0) {
        throw new PortraitAuditException("URL must not be empty");
    }
    auto schemeEnd = s.indexOf("://");
    if (schemeEnd <= 0) {
        throw new PortraitAuditException("only http and https URLs are supported");
    }
    auto scheme = s[0 .. schemeEnd].toLower();
    if (scheme != "http" && scheme != "https") {
        throw new PortraitAuditException("only http and https URLs are supported");
    }
    auto rest = s[schemeEnd + 3 .. $];
    auto hashIdx = rest.indexOf('#');
    if (hashIdx >= 0) {
        rest = rest[0 .. hashIdx];
    }
    string query = "";
    auto qIdx = rest.indexOf('?');
    if (qIdx >= 0) {
        query = rest[qIdx + 1 .. $];
        rest = rest[0 .. qIdx];
    }
    string authority = rest;
    string path = "/";
    auto slashIdx = rest.indexOf('/');
    if (slashIdx >= 0) {
        authority = rest[0 .. slashIdx];
        path = rest[slashIdx .. $];
    }
    if (authority.length == 0 || authority.canFind('@')) {
        throw new PortraitAuditException("URL must include a clean public host");
    }
    string host = authority.toLower();
    string portStr = "";
    auto colonIdx = host.indexOf(':');
    if (colonIdx >= 0) {
        portStr = host[colonIdx + 1 .. $];
        host = host[0 .. colonIdx];
    }
    if (isPrivateOrLocalHost(host)) {
        throw new PortraitAuditException("private or local hosts are not public web sources");
    }

    string netloc = host;
    if (portStr.length > 0 &&
        !((scheme == "http" && portStr == "80") || (scheme == "https" && portStr == "443"))) {
        netloc = host ~ ":" ~ portStr;
    }

    string cleanQuery = "";
    if (query.length > 0) {
        auto kept = appender!(string[])();
        foreach (pair; query.split('&')) {
            if (pair.length == 0) continue;
            auto eq = pair.indexOf('=');
            auto key = (eq >= 0 ? pair[0 .. eq] : pair).toLower();
            if (!trackingKeys.canFind(key)) {
                kept.put(pair);
            }
        }
        cleanQuery = kept.data.join("&");
    }

    string outUrl = scheme ~ "://" ~ netloc ~ path;
    if (cleanQuery.length > 0) {
        outUrl ~= "?" ~ cleanQuery;
    }
    return NormalizedUrl(outUrl, host);
}

/++
    Classify one visual-search result candidate into an explicit review state.
+/
AuditedMatch classifyMatch(MatchInput input) @safe pure {
    if (isNaN(input.similarity) || isInfinity(input.similarity) ||
        input.similarity < 0.0 || input.similarity > 1.0) {
        throw new PortraitAuditException("similarity must be finite and between 0.0 and 1.0");
    }
    if (input.httpStatus != 0 && (input.httpStatus < 100 || input.httpStatus > 599)) {
        throw new PortraitAuditException("httpStatus must be 0 or between 100 and 599");
    }

    auto trimmed = input.sourceUrl.strip();
    if (trimmed.length == 0) {
        if (input.thumbnailOk) {
            return AuditedMatch(
                MatchState.thumbnailOnly,
                input.similarity,
                "",
                "",
                "no source URL available; thumbnail alone does not verify page context"
            );
        }
        return AuditedMatch(
            MatchState.unreachable,
            input.similarity,
            "",
            "",
            "neither thumbnail nor source URL is available"
        );
    }

    auto norm = normalizePublicUrl(trimmed);
    if (input.httpStatus >= 400) {
        return AuditedMatch(
            MatchState.unreachable,
            input.similarity,
            norm.url,
            norm.host,
            "source URL returned HTTP " ~ input.httpStatus.to!string
        );
    }

    if (input.thumbnailOk) {
        return AuditedMatch(
            MatchState.verifiable,
            input.similarity,
            norm.url,
            norm.host,
            "public source URL available for manual context inspection"
        );
    }
    return AuditedMatch(
        MatchState.sourceOnly,
        input.similarity,
        norm.url,
        norm.host,
        "thumbnail unavailable; inspect public source URL directly"
    );
}

unittest {
    // 1. Valid PNG header (512x256)
    const ubyte[] png = [
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R',
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00
    ];
    auto h = inspectImageHeader(png);
    assert(h.format == "png" && h.width == 512 && h.height == 256);

    // 2. Valid GIF header (320x240)
    const ubyte[] gif = ['G', 'I', 'F', '8', '9', 'a', 0x40, 0x01, 0xF0, 0x00];
    auto g = inspectImageHeader(gif);
    assert(g.format == "gif" && g.width == 320 && g.height == 240);

    // 3. URL normalization & private host rejection
    auto n = normalizePublicUrl("https://EXAMPLE.org:443/p/1?utm_source=demo&id=9#top");
    assert(n.url == "https://example.org/p/1?id=9");
    assert(n.host == "example.org");

    bool threwPrivate = false;
    try { normalizePublicUrl("http://127.0.0.1/internal"); } catch (PortraitAuditException) { threwPrivate = true; }
    assert(threwPrivate);

    bool threwScheme = false;
    try { normalizePublicUrl("javascript:alert(1)"); } catch (PortraitAuditException) { threwScheme = true; }
    assert(threwScheme);

    // 4. Match classification
    auto v = classifyMatch(MatchInput(0.92, "https://example.org/a?ref=x", true, 200));
    assert(v.state == MatchState.verifiable && v.normalizedUrl == "https://example.org/a");

    auto t = classifyMatch(MatchInput(0.75, "", true, 0));
    assert(t.state == MatchState.thumbnailOnly);

    auto u = classifyMatch(MatchInput(0.65, "https://example.org/gone", true, 404));
    assert(u.state == MatchState.unreachable);
}
