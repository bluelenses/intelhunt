# Why this exists

A hunter who reads a new advisory has to answer one question: *could this be happening here, and where would I see
it?* Getting there means re-reading the report, copying indicators into a list, looking up technique IDs, remembering
which telemetry covers which behaviour, and writing a query by hand. It's skilled work, but most of it is
bookkeeping, and the bookkeeping is where hours go.

Language models are good at bookkeeping. They are also good at sounding certain about things they made up, and an
automated tool with query access can do real damage if nobody is watching. IntelHunt tries to get the speed without
those failure modes, by insisting on three things:

- Outputs are structured and cite their source text.
- Agents only read. Writing anything needs a person.
- Quality is tested, with numbers, on every change.

## Out of scope

Automated response (blocking, isolating, disabling accounts), replacing analysts, and becoming a SIEM.
