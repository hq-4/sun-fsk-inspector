# SUN-FSK Inspector

Check two narrow MAC frame layouts in **already decoded** local files. This is
an offline structural filter, not a radio demodulator, a complete IEEE parser,
a vendor implementation or a tool for identifying a transmitter. No runtime
dependencies outside Python 3.11+.

## Try it without a capture

From a clean source checkout on a POSIX shell:

```sh
PYTHONPATH=src python3 -B -m unittest discover -s tests
PYTHONPATH=src:tests python3 -B -c 'from test_profiles import example; from sun_fsk import inspect; print(inspect(example()))'
```

The tests construct fictional data and containers in memory. They do not need
a network, a radio, a reference archive or any real device data. The example
returns `Result(layout='standard', checksum='checked')`.

## Inspect an authorized local capture

```sh
PYTHONPATH=src python3 -B -m sun_fsk ./input.pcapng
```

With a wheel installed the equivalent command is `sun-fsk ./input.pcapng`.
Pass one regular file, not a symlink. No automatic file discovery or archive
matching. An example summary for a single synthetic short record without FCS:

```json
{"missing_fcs": 1, "rejected": 0, "short": 1, "standard": 0}
```

`missing_fcs` is a subset of accepted records. Counts are not unique packets,
devices or message rates. Exit 0 means all records matched; 1 means at least
one rejected frame; 2 means usage error or unreadable, empty, oversized,
truncated or unsupported capture. Fatal input errors produce no partial totals.

## Scope

- PCAP 2.4 and PCAPNG 1.0 enhanced packet blocks, either byte order, at most
  32 MiB per file and 256 interfaces per section. Simple and obsolete packet
  blocks are rejected. Other metadata, options and unknown blocks are skipped.
  This is not a general validator of container metadata.
- Input contract: link type 195 is treated as carrying the profile's four-byte
  little-endian CRC-32; 230 carries no FCS. This is not universal: two-byte
  checksums, link-type flags and FCS-length overrides are not supported.
  No checksum is inferred or manufactured for stripped records.
- The Python entry point `inspect(frame, fcs=True)` expects bytes, not a radio
  preamble. A structural mismatch raises `ValueError`. Both layouts check
  broadcast addressing, header termination, element boundaries, selected
  tag/length pairs and address repetition. The standard layout has one payload
  element. The short layout includes a security header, a second payload
  element and an opaque eight-byte trailer. Uninterpreted values are not
  validated. A match is neither authentication nor application identification.
- This implementation tests two structural hypotheses. It does not report
  timing, consumption, network affiliation or proprietary message meanings.
  Synthetic tests demonstrate consistency, not real-world coverage.

## Privacy and provenance

Only use inputs you have permission to process. The CLI emits counts, not raw
fields, paths, device addresses or timestamps. Counts can still be identifying.
The input file is unchanged, **not anonymized**. Paths can appear in process
lists and shell history. Do not publish captures, logs or tracebacks. Python
callers must separately manage their own input data and exception handling.

Background terminology: IEEE 802.15.4-2020 (MAC frames and information
elements), the [IANA link-type registry](https://www.iana.org/assignments/pcap/pcap.xhtml)
and the [PCAPNG format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/).
These references do not establish the two layout definitions. No third-party
manuals or capture extracts are included.

## License

This project is licensed under the [MIT License](LICENSE).
