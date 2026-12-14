# Clean-room process

This project implements the WinMX Peer Network Protocol (WPNP) for interoperability with the
existing WinMX network. The implementation is written from a written specification. The people
(or agents) who write the Rust code never see WinMX code, decompiler output, or third-party
WPNP implementations.

## Rooms

| Room | Location | Who | Inputs allowed | Output |
|---|---|---|---|---|
| Analysis ("dirty") | Analysis room (outside this repo, not published) | spec authors | WinMX 3.54 beta 4 / 3.53 binaries, the community patch DLLs, decompiler/disassembler output, public community documentation, live network traffic | `docs/spec/` |
| Implementation ("clean") | this repository | implementers | `docs/spec/` only, plus general Rust/RFC/crate documentation | everything outside `docs/spec/` |

## Rules for spec authors

- Describe facts: byte layouts, field meanings, message sequences, timeouts, state machines,
  and algorithms as numbered steps or formulas.
- Write every sentence yourself. Do not paste decompiled code, disassembly, third-party source
  code, or prose from other documents.
- Constant tables that the protocol needs to interoperate (for example cipher tables) go in
  `docs/spec/data/` as plain hex. Record where in the binary each table was found, in the
  analysis notes kept in the analysis room, not in the spec.
- Every algorithm gets test vectors in `docs/spec/vectors/`, checked against live traffic or
  against the original client.

## Rules for implementers

- Read only `docs/spec/`. If the spec is missing something or wrong, write the question in
  `docs/spec/QUESTIONS.md`; a spec author answers it in the spec.
- Do not open the analysis room, WinMX binaries, or other WPNP implementations.

## Provenance and interoperability

The constant tables in `docs/spec/data/` are facts a client needs to talk to the existing
network; they are reproduced as plain data, with no code. The test vectors in
`docs/spec/vectors/` are derived from traffic of the original client and from the interop test
bed and contain no copyrighted content. No WinMX code ships in this repository or in the
published crates. The project is unofficial and not affiliated with WinMX or its authors.
