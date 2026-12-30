# portrait-source-check

Zero-dependency D library for inspecting binary portrait image headers (PNG, JPEG, WebP, GIF) and validating public visual-search destination URLs.

Maintained by the [Face Lookup](https://facelookup.net/) team to share lightweight, offline preflight conventions for authorized portrait uploads and source-link verification. All checks run locally on technical headers and URL syntax only; visual similarity scores never confirm identity.

## Installation

Add `portrait-source-check` to your `dub.json`:

```json
{
  "dependencies": {
    "portrait-source-check": "~>0.1.0"
  }
}
```

Or in `dub.sdl`:

```sdl
dependency "portrait-source-check" version="~>0.1.0"
```

## Quick Start

```d
import std.stdio;
import portrait_source_check;

void main() {
    auto cleaned = normalizePublicUrl("https://EXAMPLE.org/p/1?utm_source=demo&id=7#top");
    writeln(cleaned.url);  // https://example.org/p/1?id=7
    writeln(cleaned.host); // example.org

    auto result = classifyMatch(MatchInput(0.91, cleaned.url, true, 200));
    writeln(result.state); // MatchState.verifiable
}
```

## Error Handling

Invalid inputs throw `PortraitAuditException`:

- Empty, truncated, or unrecognized binary image headers
- Non-HTTP(S) schemes (`javascript:`, `file:`, `data:`) or private/local hosts (`localhost`, `127.0.0.1`, `192.168.*`, `10.*`)
- Similarity scores outside `[0.0, 1.0]` or NaN

## Running Tests

```sh
dub test
```

## License

MIT — see [LICENSE](LICENSE).
