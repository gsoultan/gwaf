# Changelog

Pre-v1.0, breaking changes are allowed and every one is recorded here
(CLAUDE.md §4). After v1.0 the root package and `types/` are frozen under
semver, and the four extension interfaces are frozen hard.

## Unreleased

- **The adapters no longer pin versions with known vulnerabilities.** Gin and
  Echo took `golang.org/x/net` 0.60.0 (GO-2026-6860, 6866, 7051, 7052) and Fiber
  took fasthttp 1.51.0 (GO-2026-4950) and compress 1.17.9 (GO-2026-5841, 6865).
  The adapters do not call the affected code, but an application using one may.
- **The `net/http` middleware inspects what it says it does.** With response
  inspection on, a handler that used `io.Copy` or `http.ServeContent` was not
  inspected at all, and when its headers had been blocked its body was still sent
  after the block response. Headers that were flushed before the first write were
  not inspected either.
- **A blocked response is a whole response.** It kept the headers of the one it
  replaced, so clients waited for a `Content-Length` that never came, and got its
  cookies. It was also reported twice to `OnDecision`. And a 404 after a 103 Early
  Hints no longer goes out as a 200.
- **Response inspection no longer refuses large downloads.** Between the limit
  given to the middleware and `MaxBodySize`, and in the Fiber adapter above
  `MaxBodySize`, every response was blocked as one that could not be inspected.
  The Fiber adapter also reports blocked responses to `OnDecision` now.
- **`gwaf-proxy -response-inspection` inspects every response.** One without a
  `Content-Length`, which is most generated pages, or with brotli went through
  unread.
- **Calibration measures body rules on every request.** They read arguments as
  well and were run only for requests with a body, so what was known of their
  false positives came from a part of the corpus.
- **`gwaf lint -corpus` counts right.** Values were written over each other, so
  the share of requests a rule runs on was off by up to five in a hundred.
- **No part of a request can fill the audit log.** Method, address and route were
  written in full, so a method of 1 MB made a record of 6 MB. `target` is now
  always the kind, with the name in `key` alone, and `interpretation` is left out
  for an attack that is visible as it was sent, where it said "none".
- **Imported SecLang rules have the confidence asked for.** They got the tier above
  it, so rules imported as `Medium` blocked by default as `High` ones do, and
  `Certain` became no tier at all.
- **A SecLang rule without an ID no longer opens a hole.** An exclusion on it, such
  as `!ARGS:comment`, became an exception for every rule.
- **SecLang rules look at what they say.** `XML:/*` was the whole document with its
  markup and is now the text in it. `FILES` was the body and is now the names of
  the files. `@within` matched any value that contains one of the words, and now
  one that is such a word. An escaped quote kept its backslash. Exceptions lacked
  the `Prefix` of their rules and applied to none.
- **A SecLang operator without its argument is reported and not imported.** It
  matches every value, so a blocking rule blocked every request.
- **A schema no longer refuses requests the API allows.** Query parameters were
  compared as they were sent, so every date-time a browser encodes was refused,
  and `user%5Fid` was not checked as `user_id` is. `MaxLength` counted bytes and
  now counts characters, as OpenAPI does. `Strict` refused the values inside
  objects and lists, and a required list or object was reported missing although
  it was there. New: `Field.Nullable` and `Operation.OptionalBody`.
- **The OpenAPI reader describes documents as they are meant.** Null in a nullable
  field, unquoted numbers and dates in an `enum`, fields of more than one type,
  read-only fields and optional bodies led to refused requests, and with `Strict`
  so did API keys in the query, the alternatives of `oneOf` and parameters it
  could not describe. `anyOf` of one type and null is now checked as that type.
- **A small OpenAPI document cannot hang the reader.** Schemas that refer twice to
  the next one doubled the work at each of 32 levels. It now fails with
  `ErrTooComplex`.
- **JSON documents are read whatever they escape.** `\/` and an emoji written as
  two `\u` escapes are correct JSON but not YAML, so a document with one in a
  description was refused altogether.
- **A gRPC schema no longer refuses valid calls.** Refused were repeated numbers,
  which are sent together as bytes, and with `Strict` also messages in a `bytes`
  field, such as `google.protobuf.Any`, text that happens to read as a message,
  and types the descriptor lacks. `AssumeNoBody` refused every call of a method
  without arguments, since gRPC sends five bytes even then. Text and bytes are now
  `KindUnknown`, as nothing was ever checked about them.
- **A descriptor cannot fill memory.** Message types that hold many of the next
  one were written out to the last field, ten million of them for seven levels of
  ten. A method now gets at most 1,024 fields, and the report says what was left
  out.
- **The report says that header parameters are not checked.** They were counted
  among the constrained fields, and nothing has ever compared them.
- **A regex rule with letters outside ASCII runs on what it matches.** The
  literals taken from `É` or `(?i)é` were lower-cased in a way the prefilter does
  not do, and U+FFFD was taken for text although it also matches a stray byte, so
  such a rule was skipped on values it matches.
- **A harmless mention no longer hides the attack after it.** Rules 4024, 4025
  and 5015 looked at the first place a name occurs and stopped there, so
  `(system) ... (system)('id')` passed. Rule 4016 gave up on a pattern longer
  than 200 characters.
- **Rule 13002 reads the response body.** It ran in that phase and read only the
  headers, so a model's instructions could be disclosed in every answer.
- **A cloud metadata address in another spelling is reported as the whole value.**
  The place given was one in the rewritten address.
- **Many URLs in one value no longer hold a core.** Rule 4014 looked for the end
  of the path again from each of them, so a 1 MB form took 2 seconds. The opt-in
  header injection rule did the same with runs of line breaks. Rule 1015 joined a
  directory to every other argument and searched the result; it now compares the
  start of each.
- **A field of a base64 body is recorded as it was sent.** The attempt to decode
  it wrote over it first, so a rule about its text could not match.
- **Base64 in a protobuf field is decoded, as it is in JSON.** It hid an attack
  sent over gRPC.
- **Text inside base64 images no longer counts as fields of the document.** A few
  of them made valid JSON unreadable, and its fields were then not told apart.
- **A decision is final.** A limit met in a later phase replaced it, so with
  `FailOpen` a request already blocked became an allowed one, and `OnDecision`
  was told twice. A request that exceeds a limit now says which one.
- **`DetectionOnly` no longer refuses a body sent to an operation without one.**
- **An exception no longer switches off the rules after it.** A blocking rule
  ends evaluation where it matches, and an exception was applied afterwards, so
  an attack in any later field, header or rule was not looked at. Sending what
  one field was excepted for was enough to hide an attack in another.
- **What was not read is never reported as clean.** A request target, a plain
  body or a response body longer than `MaxValueLen`, and any value that arrived
  after `MaxArenaSize` was used up, were left out without a word, and the
  decision said `no_match`. Nested gRPC text could use the memory up on purpose
  and hide an attack in the next frame. All of them now report
  `limit_exceeded`, so the fail mode decides.
- **Text found in a binary body is named by where it was.** The offset was left
  off, so every finding in one was called `body@`.
- **Padding no longer buys a pass from a deployment that fails open.** An
  oversized or undecodable part ended the phase before any rule ran on the
  rest. The rest is now evaluated first.
- **Compressed gRPC frames share the body limit.** Each of up to 256 had the
  whole of it, so a 264 KiB body was unpacked into 256 MiB.

- **Eight operators no longer take time in the square of a value's length.**
  Tags, brackets, substitutions and interpolations that open and never close, and
  long runs of blanks or NULs, were read again from every byte that could start
  one; 64 KB of the worst case held a core for 3.8 seconds and now takes one
  millisecond. Affected: the XSS, shell, LDAP, PHP and Java detectors and rules
  1019, 3011 and 3012. What they find is unchanged.
  `TestOperatorsTakeLinearTime` holds every core operator to it.

- **A large body's working memory is released when its transaction closes.**
  Only the arena was trimmed on the way back to the pool; the transform stages,
  readings and decode buffers were kept, several megabytes for a 1 MB body, and
  then served small requests. Gateon on 2 cores with 128 clients uploading 1 MB
  each peaked at 1,278 MiB before and about half of that after.
- **Closing a transaction twice no longer pools it twice.** `Close` is documented
  as safe to repeat, and a second call let two requests share one transaction.

- **All of gwaf now exists in Rust, in `rust/`.** The engine and every ruleset,
  the OpenAPI, gRPC, GraphQL and learned schemas, the SecLang importer, the audit
  log and metrics, `gwaf` itself, an HTTP layer for kinetio-http and the reference
  proxy. It decides as this library does on the recorded requests and allocates
  nothing once warm; `make rust` fails if the two differ. On two cores the HTTP
  layer answers 2.4 to 2.8 times as many requests as the `net/http` middleware.
  The proxy does not forward WebSocket upgrades and speaks HTTP/1.1 to the
  upstream. Nothing is released yet and the Go library is still the one in use.

- **A plain SVG no longer convicts as cross-site scripting.** The XSS detector
  priced an `<svg>` element as executing on its own, so a logo or icon made of
  nothing but shapes was blocked by rule 3010/3910; gateon's benign corpus had
  recorded the SVG upload as known debt at paranoia 1. An SVG executes only
  through what it carries -- a script element, an `on*` handler, a
  `javascript:` link, an `animate` or `set` -- and each of those is still a
  signal at full weight. `svg` left the executing-tag list; the SVG-borne
  vectors from the PortSwigger cheat sheet and the DOMPurify/mXSS write-ups are
  pinned in `detect/xss/svg_test.go` and all still convict.

- **An encoded question mark beside a script or configuration name in the path
  is refused (rule 1019 is new).** Apache CVE-2024-38474 and the other
  "Confusion Attacks" (added to CISA KEV in December 2026) use `%3F` to make
  mod_rewrite drop what a rule appended: `/admin.php%3Fooo.php` passes a
  `*.php` ACL and runs admin.php, `1.gif%3Fooo.php` hands an upload to PHP.
  Core passed all of them. `IDEncodedQueryInPath` matches a decoded `?` in the
  path directly after or before a server-side extension; slugs such as
  `/wiki/Who%3F` and cache busters such as `app.js%3Fv=3` still pass.

- **Dot-only path segments count as traversal, and ASP.NET code in a path is
  refused (rule 4030 is new).** The NemesIIS probe against IIS/WSUS walks to
  the .NET webadmin page in WinSxS with `/.../` segments, which Win32 path
  normalization reads as `..` on some backends. Rule 1004 reset its count on
  the third dot, so the walk passed whenever nothing else in the request
  tripped a rule. It now reads a segment made only of dots as one walk;
  `wait.../` and `v1.2...v1.3` are not segments and still pass. The same probe
  carries VB.NET with conditional compilation in its path, and
  `IDASPNetCodeInPath` matches the code shapes in it (`HttpContext.Current.Response`,
  `Response.Write(`, `#If`/`#EndIf`/`#Const`, ASP code blocks), on the path only
  and at High confidence. .NET API documentation URLs, which name the same
  namespaces, still pass.

- **Native object streams in binary values are detected (rule 4028 is new).**
  A value gwaf treats as binary, a base64 field of 64 characters or more or a
  raw request body, is inspected as its printable runs, and the bytes that
  identify a Java or .NET object stream are not printable. So a realistic
  base64 Java gadget in a form field, a raw `application/x-java-serialized-object`
  body (Oracle PeopleSoft CVE-2026-35273), and every BinaryFormatter or
  ViewState gadget (Idunno.AntiCsrf CVE-2026-131914) passed core. The
  transaction now records the header of such a stream as its own value before
  the split; detect/javaser already reads the Java one, and the new
  `IDDotNetSerialized` reads BinaryFormatter, bare or as a ViewState's
  top-level object. An ordinary ViewState, whose top-level token is a Pair,
  still passes.
- **Client-supplied JNDI environment properties are refused (rule 4029 is
  new).** SAP NetWeaver CVE-2025-42884 needs no `${jndi:`: the SOAP call names
  `java.naming.provider.url` and `java.naming.factory.initial` directly, and
  nothing read them. `IDJNDIEnvironment` matches the `javax.naming.Context`
  environment keys, at High confidence because an application server's own
  admin console sends them.
- **Two named signatures.** `IDMOVEitSessVar` closes the drill's MOVEit gap:
  the public CVE-2023-34362 exploit sets `X-siLock-SessVar*` headers and never
  sends `X-siis-session-id`. `IDGeoServerSvcPrefix` refuses a prefixed OGC
  service name (`service=x/WFS`, CVE-2026-129243), scoped to OGC endpoint paths
  so CAS's `service=` URLs pass.
- **Eleven CVEs from the 2026-10-20 to 2026-11-28 KEV and exploitation reports
  are in the drill**, with five more SeqSQLi mutation cases and .NET
  serialization as a corpus class.

- **`schema/infer` and `gwaf tune -schema`.** Positive security had one cost
  nothing in the toolchain paid down: somebody has to write the document, and
  an API with no OpenAPI description got no schema at all. `infer.Learner`
  watches requests and drafts one: path identifiers become template segments,
  and a query parameter is declared an integer, number, boolean, UUID, date or
  bounded string when every value seen fit that grammar. It keeps shapes and
  never a value, a hash of one or an enumeration, so a learner fed production
  traffic holds nothing a breach could leak, and every count a client can drive
  has a ceiling. A draft is loose by construction (nothing required, nothing
  strict, no ranges), one value outside a shape widens the field for good, and
  `infer.WriteOpenAPI` emits JSON that `schema/openapi` compiles back to the
  same operations. `gwaf tune -schema` drafts from the corpus `tune` already
  reads, behind the same refusal to learn from traffic with attacks in it. It
  prints for review; nothing enforces a draft on its own.
- **`WithSchemaMode(SchemaObserve)` and `Transaction.SchemaViolation`.** A
  schema could only be tried against live traffic by switching the whole WAF
  to `DetectionOnly`, which stops the rules blocking for as long as the trial
  lasts. Under `SchemaObserve` a request outside the schema is recorded and
  carries on to the rules, so a description can be measured against real
  traffic while attacks are still refused. Validated values stay inert and
  failed ones are inspected in full, exactly as under the default. The default
  is `SchemaEnforce` and nothing changes for an embedder that does not set the
  mode. `schema.ViolationBody` is new: a body sent to an operation that
  declares none previously had no violation value, only a refusal.
- **A CVE drill (`make cve`, `docs/CVE-COVERAGE.md`).** "Are we covered?" was
  answered by a manual review each time a CVE landed. Each entry is now the
  exploit's request and a benign neighbour, run against core alone and with the
  opt-in bundles, and classified as structural (core refuses it with no rule
  naming it), named, gap, or embedder. Of the twelve HTTP exploits in the first
  table, ten are structural; the MOVEit session-variable headers and the Citrix
  single-`../` traversal are recorded gaps. The test fails when any entry's
  coverage changes, in either direction.
- **The Mythos corpus fails on a stale `open` note.** Twelve cases marked as
  open bypasses were already caught, so the corpus was reporting gaps that did
  not exist.

- **`leaks.Compromise()`, seven response rules that recognise an exploit by
  what it returns rather than by its request.** A new file-read or
  command-injection CVE needs a new request signature before anything
  recognises the request; an account file, the output of `id`, win.ini,
  boot.ini, an EC2 role-credential document, a phpinfo() page and a
  NUL-separated process environment look the same whichever CVE produced them.
  IDs 110201-110207, Confidence High (documentation prints sample account files
  and `id` output, so a docs site scopes them away), and included in
  `leaks.All()`.

- **Two opt-in rule sets, `ruleset/signatures` and `ruleset/leaks`, so an
  embedder no longer has to carry them.** gateon kept about a hundred rules of
  its own beside the core ruleset, and nearly all of them asked gwaf's question
  -- is this one request an attack? -- from the request alone. That is
  detection, and detection kept in an embedder is detection a second embedder
  cannot have and gwaf cannot test. `signatures.All()` is 43 indicator rules:
  named exploits (MOVEit, GoAnywhere, Follina, Text4Shell, Shellshock), web
  shell, ransomware and scanner markers, and keyword rules that reach a little
  past the structural detectors. `leaks.Credentials()`, `leaks.Disclosure()` and
  `leaks.Inbound()` are 48 rules for a credential, a card number or a stack
  trace in a response and a credential in a request, with `leaks.CardNumber()`
  exported as an operator. Nothing loads unless asked for, core gains no
  dependency, and the IDs sit in the optional-bundle range (100001-100043,
  110001-111019). Six of the rules overlap core on purpose (Log4Shell,
  Spring4Shell, `__proto__`, a NUL byte, `<?php` in an upload, a PEM private key
  in a response): core matches every payload they do, but under the tag of the
  language it parses, so an embedder that switches the Java rules off would
  lose the named exploit with them. Two were declared Medium, measured above the
  Medium ceiling on the benign corpus (1.5% and 1.07%), and ship as Low:
  `TestSignaturesEarnTheirConfidence` now holds the set to the gate core is
  held to.

- **A request in absolute form is judged as the same request in origin form.**
  RFC 9112 §3.2.2 requires a server to accept `GET http://host/index.php`, and
  `SetRequestLine` recorded that target as written. REQUEST_URI then held an
  absolute URL ending in `.php`, which is exactly what the core RFI rule (4014)
  looks for, so every PHP, JSP, ASP and CGI page was blocked for any client
  that sent absolute form while the identical origin-form request passed.
  REQUEST_PATH was wrong too: it began `http:`, so it matched no closed-schema
  operation and a closed schema refused the request as undeclared. REQUEST_URI
  and REQUEST_PATH now hold the origin form the application receives; the
  scheme and authority stay in REQUEST_LINE, and the authority is the Host the
  embedder supplies. Only `scheme://` targets are rewritten. An RFI URL in a
  parameter still blocks in both forms. `TestAbsoluteFormIsJudgedAsOriginForm`,
  `FuzzOriginStart`.

- **A response body is no longer partly inspected when something lands between
  two chunks.** `WriteResponseBody` grew one span by each chunk's length on the
  assumption that chunks are adjacent in the arena. A response header added
  between two chunks -- a trailer is the ordinary case -- broke that, and the
  span covered the header bytes and left the same number at the end of the body
  unread, so a leak placed there passed. The body is moved to the end of the
  arena in that case. `TestResponseBodyInterleavedWithHeaders`.
- **Response inspection costs about the body, not seven times it.** A 256 KiB
  text response allocated 1.95 MiB: the arena doubled its way up chunk by
  chunk, then the finished body was copied into it again to record it as a
  value, which doubled it once more. The body is now recorded where it already
  lies, and a declared `Content-Length` sizes the arena once, on the first
  chunk (`memz.Arena.Grow`). The length is a capacity hint only and is bounded
  by `MaxBodySize`; it never decides what is inspected. 256 KiB: 272 KiB with a
  declared length, 520 KiB chunked, `TestResponseBodyMemoryIsBounded` holds both.
- **A response body that fit the arena once but not twice was never
  inspected.** The second copy failing dropped the body without a value or a
  limit decision, and the response passed. Recording in place removes the copy;
  `TestResponseBodyNearArenaLimitIsInspected`.

- **Audit records are bounded on the wire, not on arrival.** `audit.NewRecord`
  cut every attacker-influenced string at a byte count and the ceiling on a
  whole record was derived from that, assuming JSON escaping "can triple a
  byte". It sextuples one: `encoding/json` writes a byte that is not UTF-8 as
  `\ufffd`, a control character as `\u0001`, and, escaping HTML by default,
  `<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`. A 2048-byte path of
  `<` -- the characters an attack is made of -- was 12 KiB in the record and
  written twice, so a request could drive the sink to half again over its
  ceiling. `FuzzRecordIsBounded` found it with a path of `0xa3` bytes. The
  bound is now on the encoded width, and a new fuzz harness
  (`FuzzEncodedWidthIsWhatJSONWrites`) fails the build if that width ever
  disagrees with what `encoding/json` writes.

Two deserialization classes that reached the origin on v0.6.3 are now detected.
A CVE/adversarial test on 2026-10-25 drove both through a live gateway.

- **YAML object-constructor tags.** A body carrying `!!python/object/apply`,
  `!!python/object/new`, or the `!!ruby/object` family is remote code execution
  the moment `yaml.load`/`Psych.load` honours the tag. gwaf grows no YAML parser
  for it: the tag handle is the signal, and it is a fixed, rare literal that an
  ordinary document never carries. New rule `IDYAMLUnsafeTag` (4026), with its
  generated body counterpart. Ordinary `!!str`/`!!int`/`!!timestamp` tags are
  untouched.
- **.NET deserialization gadget classes.** The gadget-class rule
  (`IDJavaGadgetClass`, 4012) gains the ysoserial.net family —
  `ObjectDataProvider`, `ExpandedWrapper`, `XamlReader`, `AssemblyInstaller`,
  `WorkflowDesigner`, `ResourceDictionary`, `ObjectStateFormatter`,
  `WindowsIdentity` — so a Json.NET `$type` naming one blocks. Keyed on the
  gadget class, not the `$type` key: a legitimate `TypeNameHandling` payload
  names the app's own type (`"$type":"MyApp.Order, MyApp"`) and must pass, so
  the key is not the signal. No behaviour change for a ruleset that already
  blocked these Java equivalents.

Both are `Certain`/`Critical`, both ship with a fail-before/pass-after test and
benign controls, and the Mythos corpus rose to 98/103 at 0.00% false positives.

## v0.6.3 — 2026-10-05

Six target kinds that compiled and could never match now carry values.

`ARGS_GET`, `ARGS_POST`, `ARGS_JOINED`, `REQUEST_COOKIES` and
`REQUEST_COOKIE_NAMES` were defined in `types`, accepted by the compiler and
mapped from their SecLang names by the bridge, and no transaction ever recorded
a value under any of them. `RESPONSE_STATUS` was recorded, but before the
response window `AddResponseHeader` opens, so a response-phase rule never saw
it. Every rule on these — every imported CRS rule reading `REQUEST_COOKIES`
among them — was inert, with nothing saying so.

- `ARGS_GET` is the `ARGS` entries recorded before the header phase ran (the
  query, and anything handed over with `AddArgument` by then); `ARGS_POST` is
  the ones recorded after. Both share the `ARGS` readings, so the `;` split, the
  joined duplicates and the schema-inert marks carry over unchanged.
- `REQUEST_COOKIES` and `REQUEST_COOKIE_NAMES` split every `Cookie` header on
  `;`, undecoded. A pair with no `=` is read as both a name and a value. More
  cookies than `Limits.MaxArgs` is a limit refusal, not a silent cut.
- `ARGS_JOINED` is every `ARGS` value concatenated with no separator, built in
  the body phase; one longer than `MaxValueLen` is reported as oversize.
- `SetResponseStatus` opens the response window.

**Behaviour change.** A rule on any of these that never fired will now fire.
An embedder with such a rule in blocking mode will see refusals it never saw,
and a SecLang import's cookie rules go live with it. Nothing is built unless a
loaded rule reads the kind, so a ruleset that reads none of them — the core
ruleset reads none — pays one bitmask test per kind per request phase.

## v0.6.2 — 2026-09-06

`profiles.IssueTracker` now exempts the Medium tier as well as the default one.

It named the four semantic rules — XSS, SQLi, shell, PHP — and not their 5xxx
counterparts, so the exception only half applied. The band exists so that an
exception written against a default-tier rule cannot accidentally silence the
opt-in one, which is the right design and precisely why a profile has to name
both. An embedder running a paste service at paranoia 2 still had a Rails
backtrace, a pasted regex and an HTML template refused, by 5010 and 5011, while
the rules they mirror were already exempt.

The direction is the point: a lower bar fires more readily on prose, so on an
application whose purpose is to store attack text the Medium tier is the *more*
likely of the two to refuse the page, not the less.

## v0.6.1 — 2026-09-06

A patch: two rules narrowed, one allocation removed, nothing an embedder wrote
against v0.6.0 has to change.

Both rule changes come from an embedder's benign corpus — 405 requests ordinary
applications serve, held to zero refusals — and both are the same mistake: a
rule asking a question about a *filename* while scanning a *value* that merely
contains one.

- **`SignalInterpreterPath` no longer fires on a route.** It asked whether the
  `/name` was preceded by a non-space byte and called that a path component, so
  `/api/v1/dash` and `https://app.example.com/dash` scored 5 and blocked while
  `/dash` alone did not — the false positive appeared when a route acquired a
  prefix. `dash` is a real shell; the mistake was reading "preceded by anything"
  as evidence of an executable. The parent component must now be `bin` or
  `sbin`, which keeps every real interpreter path and drops every route.
- **`IDDoubleExtension` no longer fires on a stack trace or a file list.** The
  separator switch returned true the moment an executable extension was
  followed by `;`, `:`, `,`, a space or a tab, on the stated premise that none
  of those appears in a filename. True of a filename, false of request text:
  `orders_controller.rb:22` is how every stack trace reports a line and
  `report.sh, notes.txt` is how every file list is written, and a bug tracker
  transports both all day. Every attack in that switch continues into a second
  extension or an NTFS stream — `x.asp;.jpg`, `x.php:.jpg`, `x.php::$DATA` — so
  that is now required, and it costs no bypass: an upload filter reads an
  extension, and a line number is not one.

Together they took that corpus from 1.23% refused to 0.49%, and the two
refusals left are ones the embedder chose to keep.

- **The evaluator no longer materialises a value's key once per candidate
  rule.** `evalRule` ran `string(v.Key)` on every (reading × group × candidate)
  combination while the key was constant across all of them, and its comment
  said the path was "rare on real traffic". An embedder's allocation profile of
  a benign 16 KiB JSON POST against a large ruleset put 90% of every object
  allocated on that line. It is now materialised at most once per value and
  remembered — lazily, because hoisting it outright cost the zero-allocation
  SLO on requests no rule is a candidate for. Through that embedder:
  **−72.7% allocations** (2060 → 563 per request) and **−40.8% bytes**.

  Recorded honestly: this is not reproducible in-tree. `RulesetScaling` keys
  its synthetic rules on tokens no benign body contains, so the prefilter
  nominates nothing and it measures the prefilter rather than the evaluator —
  which is why it reads 0 B/op at 10,000 rules. Several attempts to build a
  benchmark that nominates many candidates per parsed field either matched
  and short-circuited, nominated one rule per field, or exhausted the budget
  before reaching the conversion. The verification stands on the embedder's
  paired measurement; a benchmark that measures nothing was not shipped.

## v0.6.0 — 2026-08-16

The detection release. Three adversarial red-team rounds run by a fleet of
models, a blue-team hardening pass held to zero false positives, a measured
comparison against Coraza, and a 50,000-case real-attack corpus — with every gap
that could be closed without a false positive, closed.

No breaking changes: everything here is additive. The root package and `types/`
are untouched, so this is a minor bump only because there is a new core rule
(`IDXSLTRemoteInclude`) and a great deal of new detection surface, not because
anything an embedder wrote against v0.5 has to change.

The numbers, all at **0 false positives** on the benign corpus that fails the
build:

- **Real CVE traffic (nuclei-templates, 2457 payload-bearing exploits):** 94.6%
  default, 93.4% is where the full profile lands against Coraza + CRS's 89.7% —
  and gwaf does it at 63µs/request to Coraza's 932µs.
- **OWASP CRS regression payloads:** gwaf catches 98.8% of the ones it is meant
  to; the 50k corpus draws from this set among others.
- **A new 50,000-attack corpus** spanning SQLi, XSS, PHP, command injection,
  traversal, SSRF, XXE, SSTI, NoSQL, deserialization, Log4Shell, malware markers,
  LDAP, CRLF, named CVEs, and JSON/XML attacks: 82.2% overall, and the gaps that
  remain are documented with the reason each was left (session-token policy,
  YAML/pickle parsers, the ysoserial gadget-name list).
- **Ordinary API traffic (10,473 requests):** gwaf 0.00% false positives, Coraza
  + CRS 36.30%. That gap is the point: a detection number without this one is the
  number that gets a WAF switched off.

### Security

- **UTF-16 and UTF-32 request bodies are now read.** `internal/interpret`
  enumerated UTF-7 — the CVE-2026-21876 charset — and not its sibling, so a body
  declared `charset=utf-16` was inspected as interleaved NULs and passed clean
  while a Java servlet or ASP.NET decoder read it straight back to `<script>`.
  The fix took two places: the reading, and recovery in `internal/body`, because
  wide-char text is binary by every test there and never reached the reading
  layer at all.

- **`inet_aton` spellings of the cloud-metadata and loopback addresses.**
  `169.254.169.254` is also `0xa9.0xfe.0xa9.0xfe`, `0xa9.254.0xa9.254` and
  `169.16689662` to libcurl, PHP and Java. A `Certain`, default-on rule
  enumerated a few numeric forms; it now canonicalises the address through a
  `NumericHost` transform in the operator — not a chain, because a chain is paid
  for by every value in the phase and this is paid for by the two rules that
  name an address.

- **A stylesheet fetched from a URL the request named.** New rule
  `IDXSLTRemoteInclude`: `<xsl:include href="http://…">` and `xsl:import` are
  resolved at compile time, so a remote href is SSRF and, wherever the fetched
  stylesheet reaches an extension function, remote code execution. Scoped to the
  remote scheme, so relative includes and every ordinary `xsl:template` stay
  invisible.

- **`..;/` is a path traversal.** Tomcat, Jetty and Spring strip a matrix
  parameter before resolving a path, so `foo/..;/bar` walks a level up
  (CVE-2018-11784). The traversal operator read `../` and `..%2f` and not `;/`.

- **Prompt injection, in any language and at any spacing.** The Phase-6
  differentiator gained: forged chat turns and tool results
  (`{"role":"system"…}`, `function_call`, the other vendors' delimiters — the
  agentic vectors an earlier round scored 1 of 21 against); multilingual override
  (Spanish, French, German, Russian); leetspeak and whitespace-obfuscated
  phrases, matched through an anchor that keeps the widened match prefilterable;
  and the polite/sequenced lead-ins (`Please ignore…`) that a single word used to
  defeat.

- **SQL injection the scorer had the evidence for.** The tokenizer stopped at 256
  tokens and dropped a `UNION SELECT` hidden behind padding it evaluated to true;
  it now windows. `CHAR()`-style database-egress functions the scorer rated at
  the threshold but the prefilter never delivered are now declared. `--` and `#`
  comments end at the newline, as every database ends them. `CASE … WHEN … THEN`
  boolean-blind and bare `pg_sleep` are read.

- **Command injection: the Windows and CLI-option halves.** The LOLBAS
  download-and-execute set (certutil, mshta, regsvr32, the PowerShell aliases)
  and the GTFOBins readers, and argument injection into trusted tools
  (`-c core.sshCommand=`, `--checkpoint-action=exec=`, `-o ProxyCommand=`) keyed
  on the option name glued to its `=`. Both cost nothing: a command-position
  match already requires a separator, which is already a declared literal.

- **NoSQL aggregation pipeline stages.** `$lookup`, `$graphLookup` and
  `$unionWith` read across collections; `$out` and `$merge` overwrite them, and
  are graded with the query operators rather than the update ones because nothing
  sends `$out` on a user's behalf.

- **Fullwidth shell metacharacters** (`；｜＆＄` and the grave accent) fold onto
  their ASCII forms under the NFKC an origin applies before it shells out, and
  are now folded here too. The sink operators read a best-fit reading of the
  sibling value, not only its raw bytes.

- **CRLF injection into the headers worth splitting into.** The operator matched
  a line break before any header name but was nominated on only a handful;
  transfer-encoding, content-encoding, authorization, host and the x-forwarded
  set — the ones that turn response splitting into request smuggling or cache
  poisoning — are declared now.

### Fixed

- **Five false positives, all one mistake, all now zero.** A sentence fragment
  was scored as a whole imperative: `you are now` before *DAN* is an attack and
  before *a premium member* is a loyalty email. A fragment now has to be aimed at
  the model. Separately, `order=created_at&dir=desc&select=name` was blocked
  because `&dir` read as a command in position — but `dir=desc` is a shell
  assignment, not a call, and a command name glued to `=value` is now read as the
  assignment it is outside a declared command sink. And `Content-Length: 00` on a
  GET was rejected as a desync because zero was compared as the string `"0"`.

### Added

- **`test/attackgen`** — the 50,000-attack corpus generator and runner. Draws
  from nuclei-templates, the CRS regression suite and a curated seed set,
  expanded across placement and encoding, and reports detection per category
  against a benign guard that must stay at zero. The generated corpora are
  gitignored; the generator is the artifact.
- **`test/headtohead` gap analysis** — `TestCRSGapAnalysis` groups gwaf's misses
  on the CRS corpus by rule family, so a low number can be read for what it is:
  a real gap, a scope line, or CRS negative space.

### Measured

- The Coraza comparison is reproducible: `make headtohead` and `make nuclei`
  against a cloned CRS and nuclei-templates. Both numbers are reported together
  everywhere, because each corpus is its own engine's home turf and neither
  answers the other's question — CRS's suite measures agreement with CRS's rules,
  real CVE traffic measures whether an attack is caught.

## v0.5.2 — 2026-08-13

Two detection fixes, a SecLang import that carries the ruleset's own tuning, and
a guard on the tuning tool itself.

gwaf's own numbers are unchanged — **93.4%** detection against Coraza + CRS
4.25's 89.7%, false positives **0/12** against their 4/12 — because none of the
SecLang work touches the core ruleset.

### Security

- **Backtick substitution passed in a parameter named `cmd`.** A bare `` `id` ``
  is not reported by default and that is correct and measured: 1.00% of the
  benign corpus carries a backtick span, and they are `` `api.example.com` ``,
  `` `filter` ``, `` `page[size]` `` — inline code in API documentation.

  That reasoning is about a comment field, and the code applied it everywhere.
  Nobody documents an API inside `?cmd=`, and an application that hands that
  parameter to a shell is the bug `CommandSinkRule` exists to find. The limit
  now lifts inside a command sink, the same shape as the stored-command-line
  lift beside it: both say the value belongs to the attacker once the parameter
  name says where it is going.

- **A body on a method that does not take one is a desync** — CRS 920170 and
  920171. A GET or HEAD carrying a declared body or a `Transfer-Encoding` is a
  request-smuggling shape with no payload of its own: a front-end that forwards
  the body and a back-end that does not expect one leave those bytes at the head
  of the next request.

  Engine checks rather than imported rules, because a rule on "the method is GET
  and Content-Length is set" has no literal to prefilter on and would run on
  every request. `Content-Length: 0` asserts the opposite of the attack and stays
  quiet; DELETE and OPTIONS with a body are ordinary REST and are not flagged.

- **`gwaf tune` refuses to tune against traffic that is attacking you.** Every
  message it printed said "benign" and nothing checked. The failure was silent
  and permanent: a corpus containing last week's SQL injection yields an
  exception suppressing the rule that caught it, and the suggestion is
  indistinguishable from a legitimate one.

  It matters now because the corpus is meant to come from real traffic —
  `calibrate.Request` documents its shape as close to an access log — and **an
  access log is not a benign corpus.** The threshold is `High`'s own published
  ceiling of one in a thousand rather than a number chosen for the occasion.
  gwaf's own corpus reads 0.00000%; 200 benign requests with three attacks
  appended reads 1.02% and is refused. `-force` overrides.

### Changed

- **The SecLang adapter imports the ruleset's own tuning, not just its rules.**
  CRS ships 55 `SecRuleUpdateTargetById` exclusions and 20 inline `!ARGS:x` ones
  — mostly analytics cookies, `_ga`, `__gads` — and both forms were dropped. An
  import got CRS's detection without CRS's tuning and was strictly more
  false-positive-prone than CRS itself.

  An inline exclusion used to drop the **whole rule**, so detection went with the
  tuning: 18 more rules now import (267 → 285), and 51 exceptions translate.
  Regex-qualified keys are refused rather than approximated — a too-broad
  exception is a wider hole in the firewall.

  **CRS conformance 41.0% → 49.1%** (2079 → 2486 of 5066).

  Exceptions arrive on `seclang.Report.Exceptions` and are **not applied**: an
  exception is a hole in a firewall and the embedder decides which holes their
  deployment has.

### Documentation

- **`gwaf learn` shipped as `gwaf tune`.** CONCEPT.md §12 advertised a command
  that does not exist. The analysis — read traffic, find rules firing on what is
  not an attack, derive the narrowest exception, print it for review — is all
  there. What is left is turning *your* logs into requests, which belongs to the
  embedder: there is no universal access-log format, so a parser for one fails
  the Dependency and Environment tests.
- **Chained `SecRule` support rejected, with the decomposition.** Of 55 chains,
  37 need variables gwaf refuses by design, 920181 is already caught by desync
  detection, and most of the rest are protocol hygiene CRS runs at low paranoia
  feeding a score. After all that it is three rules, two of which shipped above.
  Recorded so the 55 does not get re-quoted.

## v0.5.1 — 2026-08-13

Two detection fixes and the last missing body parser. Both fixes were found by
classifying the RCE misses in the nuclei corpus instead of guessing at them, and
neither added a rule — each made a rule that already existed reachable.

Detection **93.1% → 93.4%** (2295/2457) against Coraza + CRS 4.25's 89.7%, with
false positives unchanged at **0/12** against their 4/12 and every rule still
inside its declared confidence tier on 10,473 benign requests. Every latency SLO
passes in strict mode.

### Security

- **`CommandSinkRule` read the value raw; the shell reads it decoded.** The rule
  is nominated by the argument *name*, so it carries no transform chain — "names
  arrive already decoded", which is true of names. Its operator then reads the
  sibling *value*, which is not decoded, so percent-encoding the spaces evaded it:

  | payload | before | after |
  |---|---|---|
  | `cmd=nslookup oast.example.com` | blocked | blocked |
  | `cmd=nslookup%20oast.example.com` | **allowed** | blocked |
  | `cmd=echo%20-n%20X%7cmd5sum` | **allowed** | blocked |

  CVE-2023-45878 in the corpus is exactly that shape. It survived because the
  obvious test case cannot see it: `cat%20/etc/passwd` was always caught, since
  the path scan finds `/etc/passwd` at any spacing. Only a payload whose *sole*
  signal is command-position structure slipped through, because that is the one
  scan needing the space to delimit tokens.

  Both readings are now evaluated, raw and decoded, rather than one replacing the
  other — decoding erases evidence as readily as it reveals it. The decoded form
  is built only when the value contains `%` or `+`, on a stack buffer.

- **The canonical SSTI probe scored below the bar.** `{{7*7}}` — the payload
  every scanner sends to find out whether a template engine evaluates input —
  was noticed and not reported: `SignalArithmeticProbe` weighed 2 against a
  threshold of 5.

  The justification, in the comment and in a test named *"records that `{{7*7}}`
  cannot fire alone"*, was that "`{{ 2*n }}` is a real template". True, and it
  does not apply: the probe requires a digit on **both** sides of the operator,
  so `{{ 2*n }}`, `{{ price*qty }}`, `{{ item.count * 2 }}` and `{{ x*3 }}` raise
  nothing. The weight was calibrated against a case the code already excluded.

  Measured before changing it, because a weight is a false-positive claim: of
  84,682 benign values, **1,918 carry template delimiters and zero carry constant
  arithmetic inside them**. A template that computes `7*7` would be written `49`.

  SSTI **2/4 → 3/4** (Coraza 1/4), injection 9/14 → 10/14, fileupload 45 → 46/52.

### Changed

- **`{{7*7}}` and `${7*7}` now block by default.** An adopter whose traffic
  legitimately carries constant arithmetic inside template delimiters — a
  templating tutorial, a documentation site quoting one — needs a scoped
  exception. Ordinary template syntax is unaffected and was measured to be so.

### Added

- **An XML body parser** — the last format with no structural parsing. Element
  text and attribute values are now extracted as named fields (`order@id`,
  `soapenv:Envelope.Body.cmd`) with per-field ceilings, where before an XML body
  was one undifferentiated blob.

  **It never expands an entity.** Not "expands them safely" — never at all.
  `&lt;`, `&foo;` and a nine-deep `&lol9;` chain are copied through as the bytes
  they are, which makes billion-laughs structurally impossible rather than
  bounded: there is no expansion step to cap. A rule wanting the decoded form
  asks for it, the way everything else in the engine does.

  Parsing is an **additional** reading, not a replacement: the raw body is still
  scanned, because the DOCTYPE lives outside every field the parser emits. Wiring
  it in without that took the XXE corpus cases from blocked to allowed, which is
  the multi-interpretation invariant failing in the one place it was easy to miss.

  Deserialization detection 13/14 → **14/14**.

- **`gwaf lint -corpus` measures prefilter selectivity.** A rule is *prefiltered*
  when its operator declares a required literal and *selective* only when that
  literal is absent from ordinary traffic; `detect_xss` declares `"`, so it is
  both prefiltered and evaluated on all JSON traffic. Reported, never gated —
  and the output says to narrow a literal **only** when the scan it guards
  matches byte-for-byte, because a broad literal is usually what keeps a tolerant
  matcher reachable. See `.serena/memories/rejected_literal_hints.md`.
- **Releases ship an SBOM and SLSA provenance**, which `SECURITY.md` had promised
  while v0.5.0 shipped zero assets. One CycloneDX document per module: core lists
  **0 components**, `adapters/gin` lists 29 — the zero-dependency claim in a form
  an adopter can check. Verify with `gh attestation verify`.
- **`linux/amd64` benchmark numbers** in `docs/BENCHMARKS.md` §2b, including the
  two SLOs a shared CI runner does not meet.
- **CRS conformance measured for the first time**: 2079/5066 (41.0%) through the
  SecLang adapter with exact rule-ID matching. Read it beside the 93.4% on real
  CVE exploits — the two ask different questions.

## v0.5.0 — 2026-08-12

The cycle where the documented invariants were checked instead of believed.

Almost every entry below started the same way: a claim written in a comment, a
doc or a test name, and nothing enforcing it. The off-origin rules had been
inert across a version bump while the benchmark harness kept publishing their
numbers. The literals contract — the assertion the whole prefilter thesis rests
on — was fuzzed for seven detectors and no rules. `PERFORMANCE.md` forbade
truncating input while six of seven detectors truncated. The hot-reload
guarantee had no test. Each is fixed, and each now has a harness that fails the
build if it regresses.

Detection went **85.9% → 93.1%** against Coraza + CRS 4.25's 89.7% on 2,457
nuclei-templates exploits, with false positives unchanged at **0/12 against
their 4/12** throughout. Latency 63 µs against 968 µs.

### Upgrading

Two ways to lose coverage silently, both now reported by
`(*gwaf.WAF).Diagnostics()`:

1. **The off-origin redirect and SSRF rules need `gwaf.WithOrigins("your.host")`.**
   Without it they compile, lint clean and report nothing — there is no "here"
   for a destination to be foreign to, and the request's own `Host` header is
   attacker-supplied so it cannot stand in.
2. **Opt-in rules need `core.WithBodyPhase(...)`.** `core.Default()` mirrors its
   argument rules into the body phase; a rule added through `WithRuleset` is
   compiled exactly as written and sees the query string only. `SSRFParamRule`,
   `SQLSinkRule` and `PathSinkRule` all exist for endpoints that take JSON
   bodies, so the unwrapped form inspects the one place the payload usually is
   not. `CommandSinkRule` is the exception — it keys on the argument name.

The published latency SLO for a benign 1 KiB JSON POST moved from **15 µs to
20 µs**, measured at 17.8 µs. That is the stated half of a trade: the core
ruleset grew by eight rules and gained a constant-folding reading, detection
rose seven points, and false positives did not move. `make slo` binds the
targets and its exit code now depends on them.

### Security

- **A value ending in a bare quote crashed the request.** `foldStringConcatInto`
  stripped a closing quote from every quoted run it scanned, including the runs
  that did not have one. For a value whose last byte is a quote the run starts
  and ends at the same index, so excluding a delimiter that was never there
  slices backwards and the runtime kills the goroutine mid-request.

  A WAF that panics on a crafted value is a WAF an attacker can take out of the
  request path. None of the inputs involved is exotic — `system('id`, `x"`, a
  trailing backslash — they are what a truncated payload and an ordinary scanner
  probing quote handling look like, which is most of what a WAF sees. Introduced
  this cycle and not present in v0.4.2, so nothing shipped with it.

  `FuzzBuild` had covered this function since the day it was written and did not
  find it, because not one of its seeds contained a quote: `ClassStringConcat`
  was added to the code and not to the corpus. Adding the seeds turned up 433
  new interesting inputs in 40 seconds. A seed corpus is part of the class, not
  decoration for it — extending a target's reach by editing only the code under
  it is how a fuzz target reports coverage it does not have.

- **The audit record amplified the request it was describing.** A 1 MiB
  parameter name produced a **3.1 MiB** record. `MatchedBytes` was bounded at
  256 bytes and nothing else was, so the name was written as the key, again in
  the suggested exception, and a third time inside the rendered target —
  `ARGS:<key>`, a field that does not look like it carries attacker input.

  A 1 MiB *value* produced 672 bytes, correctly, which is why this survived
  review: the field that looked dangerous was the one already handled.

  An audit sink a client can drive to three times its input is the sink becoming
  the outage. Filling a disk or a SIEM quota is a denial of service that also
  destroys the evidence of the attack that caused it.

  Bounding the key took it to 1.05 MiB; bounding the target as well took it to
  1,230 bytes; then the harness failed a third time on the exception's path.
  Field-by-field is the wrong unit, so every attacker-influenced string now goes
  through one bound and the test asserts a ceiling on the **serialized record**
  rather than on a list of fields somebody must remember to extend. `MaxKeyBytes`
  (256) is `body.Limits.MaxKeyLen`, the answer this project already gave to how
  long a parameter name is; `MaxPathBytes` is 2048. Truncation is marked, because
  a key an operator searches for and cannot find reads as a broken log rather
  than an abbreviated one.

- **`telemetry` needed no fix and can now fail if that changes.** Its package doc
  has always refused per-route labels, on the grounds that unbounded cardinality
  is how a metrics endpoint becomes the outage. That was a comment. A harness now
  puts 5,000 distinct paths, parameter names, client IPs and user agents through
  `Observe` and asserts what comes out: **5 rule keys and 1 severity key**,
  because the maps are keyed by rule ID and a typed constant. It exists for
  whoever later adds `ByPath` to make a dashboard nicer.

- **`seclang` parsed without bounds, and without a stated trust boundary.**
  Those are the same gap. A test comment called it "a build-time tool", but
  `Parse` is exported from a module anyone may import, and the first adopter
  stores user-authored SecLang in a rule database — a parse of somebody else's
  bytes at runtime, in a shared process.

  The measurement decided the shape of the fix. A ceiling on total source would
  not have helped, because the cost is driven by a *single operator argument*:

  | input | rules | before | after |
  |---|---|---|---|
  | real CRS, 27 files, 711 KB | 250 | 55 MB | 55 MB |
  | one 1 MB `@rx` pattern | 0 | **264 MB** | 12 MB |
  | one 10 MB `@pm` line | 0 | **423 MB** | 118 MB |

  A megabyte of input is nothing; a megabyte in one pattern is a quarter of a
  gigabyte of compiled program. `Options.MaxPatternBytes` bounds the argument
  before it is compiled, defaulting to 64 KiB — about seven times CRS's longest
  operator argument of 8,504 bytes, so no honest ruleset comes near it.
  `MaxSourceBytes` (32 MiB) and `MaxRules` (100,000) bound bulk. Zero means the
  default and a negative value means none, so a build step compiling its own
  rules can opt out while a caller who never read this still gets the bound.

  RE2 already refuses the classic program-size bombs — `(a{1000}){1000}` and a
  two-thousand-deep alternation are both rejected during compilation — so those
  are pinned as controls rather than fixed. CRS conformance still passes.

- **The middleware read request bodies without a bound, so the firewall was the
  denial of service.** `captureBody` called `io.ReadAll` on a client-controlled
  stream. The engine rejects a body over `MaxBodySize` — 1 MiB by default — but
  that check happens *after* the bytes are in memory: a 256 MiB body allocated
  **572 MiB** to reach a verdict available at 1 MiB, because `io.ReadAll`
  doubles its buffer as it grows. A handful of concurrent requests ends the
  process.

  This is a plain violation of CLAUDE.md §2's "no unbounded reads from a
  request. Ever", in the one file every Profile-A adopter runs — and `gin`,
  `echo` and `proxy` all delegate to it, so four of the ten modules shared it.

  One byte past the limit is enough to know a body is over it, so that is what
  is read now: **572 MiB → 2 MiB**, same 403, same `ReasonLimit`.

  The handler still sees a whole body, and that half matters as much. Truncating
  for the origin would be worse than the bug — under `FailOpen` an oversize
  request proceeds, and a silently shortened body loses data while protecting
  nothing. The buffered prefix is chained to the unread remainder, so the
  handler streams the rest and the middleware never holds more than the limit
  plus one byte.

- **`COPY ... TO PROGRAM` walked through.** It is PostgreSQL's `INTO OUTFILE`:
  the shortest path from injection to command execution, since the server runs
  the string as a shell command. `'; copy (SELECT '') to program 'curl …'-- -`
  reached the corpus and was not detected, because `program` is an identifier
  rather than a function call and nothing looked for the pair.

  The check has to sit outside the keyword switch, which is the part worth
  recording: `from` is a keyword to this tokenizer and `to` is not, so a check
  written in the obvious place would have caught the read direction and silently
  missed the write one — the direction that matters. `sqli` also gained the
  `FuzzLiteralsAreExhaustive` target that `shelli`, `ssti` and `nosqli` already
  had, since adding a signal is exactly when that contract can break.

- **Six of seven detector classes could be bypassed by padding.** Every semantic
  detector bounded its work with a constant named `maxScan` and applied it by
  truncating — `src = src[:maxScan]`. The reasoning written beside each one is
  sound and still true: signals are local to one command, one tag, one header.
  But locality justifies a bounded **window**, not a bounded **prefix**. The
  payload never needed to be longer than the bound; it only needed to sit past
  it.

  Measured, with the payload after N bytes of ordinary text:

  | detector | bound | missed at |
  |---|---|---|
  | `phpi`, `javaser`, `ldapi` | 8 KiB | 16 KiB |
  | `shelli`, `xss`, `ssti` | 64 KiB | 128 KiB |

  Only `sqli` — the one detector with no such constant — was unaffected.

  This is the technique the 2026 literature calls the WAF blind spot, and the
  answer gwaf already had for it was one layer too high. `noteOversize` in
  `transaction.go` states the rule exactly: *"Inspecting the first 64 KiB of a
  value and reporting the request as clean is a bypass with a padding step."*
  The transaction layer refused to do it and every detector did it anyway.

  Fixed by `internal/scan`, which walks the value in overlapping windows so the
  per-window bound that made the detectors affordable is kept while the whole
  value is covered. Overlap is sized proportionally — a signal cannot straddle a
  boundary, since the longest any detector reports is measured in tens of bytes
  against a 1–4 KiB overlap. `TestPaddingPositionDoesNotHide` pins 14 payload
  classes at six padding depths.

  `graphql` and `nosqli` are deliberately left alone: GraphQL scores *global*
  document structure, where a window is not a document, and the NoSQL detector
  reads parameter names, which `MaxKeyLen` already bounds at 256 bytes — four
  times under its own limit.

  **Cost, stated plainly.** `BenchmarkBenignLargeBody` goes from 11.5 ms to
  18.1 ms on a 1 MiB body — 58% slower, because roughly 99% of that body was
  previously not inspected at all. That is not an efficiency regression; it is
  the removal of a shortcut that was a bypass. Benign 1 MiB bodies are still
  allowed, verified, so the cost is time rather than false positives. The
  committed `bench/baseline.txt` figure (7.8 ms) predates this and was recorded
  on different hardware — the same benchmark measured 11.5 ms on this machine
  before the change — so it is left in place rather than silently rewritten.

- **RFC 5987's `filename*` parameter was never read.** `headerParam` requires
  the parameter name to be followed by `=`, and `filename*` is followed by `*`,
  so `filename*=UTF-8''%3Bwhoami` was extracted by no one. The origin
  percent-decodes it — the grammar says the value is encoded, so every origin
  that reads the parameter at all decodes it — and gwaf had never seen those
  bytes. It is now decoded and emitted *alongside* the plain `filename` rather
  than replacing it, because RFC 6266 prefers the extended form while a great
  deal of code reads whichever it looked for first, and both are
  attacker-supplied.

- **A multipart body labelled `application/x-www-form-urlencoded` was not read
  as multipart.** The WAFFLED field survey found over 90% of live sites accept
  the two interchangeably, so for most origins that request *is* multipart and
  gwaf was reading one flat urlencoded pair the origin never sees. The mirror
  image was already handled, because `SniffJSON` is applied on the form path;
  this direction had nothing. `body.SniffMultipart` derives the boundary from
  the body — the header being the thing not believed — and requires a legal
  RFC 2046 boundary plus a real part header, so a diff, a PGP block, a YAML
  document or a CLI transcript beginning with `--` does not qualify.

- **A command injection in the most obvious place it can appear walked through.**
  `?cmd=;whoami` was not detected. The query parser split pairs on `;` as well as
  `&`, so the pair became `cmd=` plus a stray `whoami` and the value `;whoami`
  never existed for the shell detector to score — which it does, at 5 against a
  threshold of 5. The same payload was blocked in a form body, in a JSON body,
  and with the semicolon percent-encoded. Only the rawest spelling got through,
  which is why every hand-written test passed.

  Splitting on `;` was deliberate and half right: some origins do accept it. The
  half it missed is that committing to that reading **discards the other one**,
  and the other one is what most origins do — Go's `net/url` has rejected `;`
  since 1.17 and PHP's `arg_separator.input` defaults to `&` alone. So for the
  common origin gwaf split where the origin did not.

  Both readings are now recorded. This is the CVE-2026-21876 shape one layer up
  from where the same function already guarded against it: its own comment says
  decoding here "would pick a single interpretation and throw the others away",
  and splitting was doing exactly that. **Canonicalization is
  multi-interpretation includes deciding what the values are, not only what they
  decode to.**

- **Payload padding is not a bypass, and now there is a test that says so.**
  Burying a payload past the inspection window is the technique the 2026
  literature is loudest about, and it works against most of the market because
  most of the market truncates — AWS inspects the first 8–64 KiB depending on
  the resource, F5 the first 64, and forwards the rest uninspected. gwaf does
  not truncate: an oversize body is `ReasonLimit`, blocked under the default
  `FailClosed`. That was already true by construction and had no test, which is
  how a property becomes a regression. `TestPayloadPaddingIsNotABypass` pins all
  three halves, including that a payload at 500 KiB depth is still detected and
  that `FailOpen` admits the request while still reporting `ReasonLimit`.

- **The off-origin rules could not match a protocol-relative destination.**
  `offOriginOp.Literals` returned `"://"` and the colon-prefixed backslash
  forms, while its own doc comment said the invariant was "two adjacent
  slash-or-backslash bytes" and listed `"//host"` among the forms it matched.
  The narrower claim reads like a tightening of the same statement and is not
  one: it excludes every destination the scheme is omitted from.
  `redirect_to=//evil.tld/` navigates off-origin in every browser, `absoluteHostOf`
  parses it correctly, and the prefilter never nominated the rule — so the
  handling was right and unreachable. Now `"//"`, `/\`, `\/`, `\\`. Measured:
  no change to nominations on benign traffic, because a benign absolute URL
  contains `://` and was always a candidate.

  **Literals are the one place where being more specific is a bypass rather than
  an optimisation.** Three corpus cases fail without this fix.

### Performance

Every SLO in CLAUDE.md §2 passes in strict mode on darwin/arm64, 200,000 samples
per workload: benign GET p50 **1.125 µs** (target < 2 µs), benign POST 1 KiB JSON
p50 **18.25 µs** (< 20 µs), worst p99 **22.79 µs** (< 100 µs), heap growth over
20,000 transactions **−7,720 bytes** (target 0), per-transaction footprint
**2.4 B**. Allocations on the benign path are **0/op**, unchanged from v0.4.2
despite eleven new rules, a new reading class, and windowing across seven
detectors.

- **Large bodies got slower, and that is the fix working.** `BenignLargeBody`
  (1 MiB JSON) went from 88 MB/s to 51 MB/s against v0.4.2. The cause is not a
  regression: v0.4.2's detectors truncated at `maxScan = 8192` and read the first
  8 KiB of a 1 MiB body, so **99.2% of it was never inspected**. That truncation
  *was* the padding bypass this release closes with `internal/scan.Windows`. The
  cost buys 128× the coverage, at the same allocation count. Reverting it
  reopens the bypass.

- **The XSS detector folded and hashed every word of every document.** Profiling
  the above put `detect/xss` at 47% of samples on a body containing no `<` at
  all. The sink lookup walked, case-folded, hashed and map-probed every word —
  `mapaccess1_faststr` plus `aeshashbody` were 13% of the profile — and
  `matchesScheme` ran the tolerant entity-decoding matcher once per executing
  scheme for every `j`, `v`, `l`, `m` and `d` byte. Gating the sink lookup on a
  lead byte derived from the sinks table, moving `callFollows` ahead of the map
  probe, and dispatching schemes on their lead byte gives **−9.83%** on
  `BenignLargeBody` (p=0.000, n=12, paired and interleaved) and one allocation
  fewer. Detection is unchanged and `Attack` latency is unchanged (p=0.53) —
  benign throughput was not bought with detection latency.

- **Structurally, eleven new rules cost one new plan group.** 90 → 101 rules,
  all 101 prefilterable, still **0 unconditional**. The only new target×chain
  group is the empty transform chain on `FILES_NAMES`, which costs nothing on a
  request that is not a multipart upload. Literals grew 837 → 973 and the
  automaton 9,068 → 11,120 states.

- **Known, not fixed: `detect_xss` declares `"` as a required literal.** Every
  JSON body contains a quote, so the XSS prefilter never filters JSON traffic and
  those rules evaluate on all of it — while `gwaf lint` correctly reports them as
  prefiltered, because they are. The quote is load-bearing (attribute injection
  such as `" onmouseover=…` carries no `<` and no `(`), so it cannot simply be
  dropped. The two real fixes — reporting to the operator *which* literals hit,
  and not re-scanning a body that was already parsed structurally — change the
  `Operator` interface or the body pipeline, and neither belongs in a patch
  cycle. Recorded in `.serena/memories/prefilter_literal_selectivity.md`.

### Fixed

- **`stages.apply` wrote two parallel arrays per transform step.** `val[i]` and
  `changed[i]` are written on every step of every chain, and as parallel slices
  each store lands on a different cache line — the profile put the pair at 180ms
  of `apply`'s 780ms flat, more than the transforms themselves cost. Merged into
  one slice of structs so they share a line, which is also what Green Tea's
  locality-sensitive collector prefers. **−2.1%**, measured paired.

  **A dense-transition table for the automaton's depth-1 states was built and
  reverted**: 4.3% *slower*, measured. The extra branch in `child` plus growing
  `node` from 24 to 28 bytes cost more than the linear scan saved. The package
  comment already said so — "nodes have few children in practice, which makes a
  short linear scan over contiguous bytes faster and more cache-friendly" — and
  it was right. Recorded in decisions.md so it is not rebuilt.

- **A urlencoded body with no `=` was shown to value-reading rules as empty.**
  `ParseForm`'s own comment said such a token is "worth inspecting either way"
  and the code then emitted it with an empty value, so only rules targeting
  `ARGS_NAMES` ever saw it. `POST /` with `<script>alert(1)</script>` — one
  nameless parameter — was therefore invisible to the XSS rules, while the same
  bytes with *no* `Content-Type` were caught, because that path falls back to
  inspecting the raw body. The token is now emitted as both name and value,
  since which of the two it is depends on a parser gwaf does not run.

- **Every corpus measurement in the repository ran with the off-origin redirect
  and SSRF rules inert.** v0.4.1 correctly made them require `WithOrigins` —
  the fix for a bypass that read the attacker-supplied `Host` header — and no
  harness was updated, so `test/headtohead` and the evasion corpus measured two
  rules that could not fire. The `tuned` configuration explicitly opted into
  `core.SSRFParamRule` and then reported its detection rate. `gwaf.New` had been
  printing the warning into the test log both times; nothing read it.

  Re-measured against nuclei-templates with origins declared: **redirect 13/60 →
  55/60** (Coraza + CRS: 3/60), **SSRF 5/63 → 44/63** (14/63). With the
  separator fix and rule 4021 alongside it, tuned detection goes **85.9% →
  90.0%**, ahead of Coraza + CRS's 89.7% for the first time, with false
  positives unchanged at 0/12 against their 4/12. README is updated. The evasion
  corpus now declares a `redirect` and an `offssrf` class with 18 attack cases
  and 11 benign counterparts, so this cannot go quiet again.

- **Opt-in rules never got a request-body counterpart.** `withBodyPhase` runs
  inside `core.Default()`, so a rule added through `WithRuleset` is compiled
  exactly as declared — at the header phase, seeing the query string and never a
  form or JSON body. The one-liner in `SSRFParamRule`'s own godoc therefore
  built a rule that could not inspect the bodies webhook and import endpoints
  are made of. Exported as **`core.WithBodyPhase(set)`**; every opt-in rule's
  documented example now uses it.

  This is the second time this exact bug has shipped. The first is recorded at
  `core.go`'s `bodyPhaseOffset`: two of ten injection rules were mirrored by
  hand, so a payload blocked in a query string sailed through in a JSON body.
  Generating the pair fixed it for core rules and left embedders on the old
  footing.

### Added

- **Rules 4023 and 5015, process-spawning calls in any language.** RCE
  302/378 → **306/378**, tuned detection **92.7%**.

  Java was already read structurally by `detect/javaser` and Node got rule 4021;
  every other language was open. Probing each in turn found PHP `system(`,
  `passthru(`, `shell_exec(`, `popen(`; Python `os.system(` and `subprocess`;
  R `system(paste(...))`; and Groovy `.execute()` all undetected — four of them
  live corpus exploits, and none an encoding or scheduling problem. The payload
  is a plain call to a documented API and nothing was looking for it.

  `detect/phpi` declines these deliberately: it requires a danger call to be
  attached to surrounding PHP, which is right for a detector reading PHP
  structure. This rule asks a different question — "does this value name a way
  to start a process" — which is about the API rather than the language wrapped
  around it.

  **Split across two tiers along a line this repository had already drawn.**
  The first draft blocked `system('id')` at High and
  `TestMediumTierIsOptInAndReachable` caught it: that test names the payload as
  "an executing call with no surrounding PHP… a shape ordinary data takes, which
  is exactly why the default declines to block it". So an API naming one thing
  (`passthru(`, `os.system(`) is High and ships enabled, while a word that also
  means something else (`system(`, `exec(`, `spawn(`) is Medium and reachable
  through `WithMinConfidence` — paired there with the quoted command or nested
  call a real invocation carries.

- **`core.CommandSinkRule(id)` and `shelli.SinkOperator()` — a command line in
  a parameter whose *name* says the application hands it to a shell.

  **Nothing in the detector was broken.** `detect/shelli` scores `id` at exactly
  its threshold when told the parameter is a command sink, and has since that
  mode was added. The value never reached it: the prefilter nominates the shell
  rule by scanning *values* for separators and interpreter paths, and `cmd=id`
  contains neither. Four corpus exploits walked through a detector that would
  have caught all of them.

  `.serena/memories/decisions.md` recorded this as an open engine question —
  "how does a key-anchored rule get scheduled without becoming unconditional" —
  and the engine already had the answer. The rule targets `ARGS_NAMES` and
  declares the sink names as its literals, so the automaton nominates it by
  matching the **name**; the operator then reads the sibling value and scores
  that. The sibling is used to convict, never to acquit, which is the direction
  `rules.EvalContext` documents as sound.

  RCE 297/378 → **302/378**, auth-bypass to 16/23 (level with CRS), tuned
  detection **92.6%**.

- **`core.PathSinkRule(id)` — a traversal segment or a local-file scheme in a
  parameter the application resolves as a path. LFI goes from 629/674 to
  **647/674**, past Coraza + CRS's 643, and tuned detection to **92.4%**.

  The core traversal rules require *two* levels, because one is genuinely
  ambiguous in a value — relative references are everywhere. Eighteen of the 45
  LFI misses were a single level, and every one of them was in a parameter whose
  name said the value was a path: `filePath=../conf/db.properties`,
  `fpath=../ecology/WEB-INF/web.xml`, `lang=../`. One `../` is ambiguous in a
  value and is not ambiguous in a parameter called `filePath`, so this reads
  `ctx.Key` like SSRFParamRule and SQLSinkRule do.

  **`file://` moves here from the SSRF scheme rule's exclusion list.** Rule 11002
  left it out on the reasoning that "the local-file case is already covered by
  the traversal and sensitive-file rules"; the corpus falsifies that —
  `"source":"file:///etc/"` carries no traversal and names no sensitive file, and
  walked through three times. The original false-positive concern was real and is
  answered by scoping rather than by dropping it: the benign corpus holds three
  `jar:file:///opt/build/app.jar!/META-INF/MANIFEST.MF` values under an
  `artifact` key, which is not a path sink, so this rule never sees them.

  Opt-in, because a file manager navigates with `../` as its product.
  `page`, `target`, `name` and `id` are excluded from the sink names — each is
  what an ordinary form calls something that is not a path.

- **`core.SQLSinkRule(id)` — a whole SQL statement in a parameter the
  application hands to a database. With it and the COPY fix below, SQLi goes
  from 65/83 to **69/83**, level with Coraza + CRS, taking tuned detection to
  **91.6%**.

  `detect/sqli` looks for *injection* — a value that starts as data and becomes
  SQL partway through — and a parameter whose entire value is a valid statement
  breaks nothing, so every grammar signal it reads is legitimately absent. Same
  distinction `detect/shelli` draws when it declines to read a value that is a
  command line from its first byte.

  Opt-in, because the request cannot tell the two apart and the benign corpus
  proves it: `{"name":"Q1","query":"select revenue where region = 'EU'"}` is a
  report DSL doing its job. Whether *this* application hands user-supplied SQL
  to a database is the Ownership test. `query`, `q`, `search` and `filter` are
  deliberately absent from the sink list for the same reason — each is what a
  search box is called.

- **The benchmark baseline is re-recorded on the release machine**, and the
  benchmarks are quiet now. The committed baseline read 7.8 ms where this
  machine measures 11.5 ms for the same workload, so `bench-compare` had been
  meaningless — a comparison against hardware nobody has.

  Recording it surfaced a second problem: `gwaf.New` reports an inert rule
  through `slog.Default`, which is right in production and wrong in a
  benchmark. `go test` echoes it to stdout and a benchmark run constructs
  thousands of WAFs, so the first attempt came back with **193 log lines
  interleaved among 319 results**, against zero in the previous baseline. A
  `TestMain` silences the default logger for the package; the two tests that
  assert on the diagnostic supply their own logger and are unaffected.

  The new baseline is 519 results across all ten modules, ten runs each, taken
  at a load average of 2.1 with `bench-guard` satisfied.

- **`gwaf lint` reports the diagnostics** — which rules need configuration before
  they decide anything, with the fix beside each. Same list
  `(*gwaf.WAF).Diagnostics()` returns at construction, surfaced where a
  developer looks at build time.

  Reported rather than failed, deliberately. `lint` builds the default ruleset
  with no embedder configuration, so the off-origin entry is always present and
  always will be — making it an error would be a gate that is red every day, and
  a gate that is always red is one nobody reads.

- **`(*gwaf.WAF).Limits()`** — the configured bounds, exported so an integration
  can bound what it reads. The middleware could not size its buffer without
  knowing the ceiling the engine would apply, which is how it came to apply none
  at all.

- **Preflight and gRPC framing are pinned as passing** (`middleware`). A CORS or
  gRPC-Web preflight is a method, a path and a few headers with no body and no
  arguments, and gwaf's rules are almost entirely anchored on argument values —
  so it passes on both the default and the fully tuned configuration, including
  from a foreign `Origin`. **gwaf does not do CORS policy**: whether `evil.tld`
  may call your API is a question about identity, which the embedder owns.

  Pinned because it is what a future rule breaks by accident. A rule matching on
  `Access-Control-Request-Headers` or on an `OPTIONS` request line would break
  every browser client of every adopter at once — and would look like a CORS bug,
  since a 403 carries no `Access-Control-Allow-Origin` and the browser reports
  the missing header rather than the block.

  The one configuration where preflight *is* rejected is pinned too:
  `Schema.Closed()` treats a request matching no operation as a route that does
  not exist, and OpenAPI documents routinely omit `OPTIONS`. Confirmed at 403,
  with declaring the operation as the in-band fix — though running the CORS
  middleware ahead of gwaf is usually better.

- **The transform-chain inventory is pinned** (`TestTransformChainInventory`).
  Chains are the expensive axis — each is materialised once per value per phase,
  and `decisions.md` records that going from ten to twelve once cost more than
  ninety extra literals did. A rule author adding a novel chain pays that for
  every value in the phase, and nothing told them.

  The audit that produced it found the set already minimal, which is worth
  stating because the plan predicted otherwise. `gwaf lint` reports 14, and that
  is 6 distinct chains across 4 phases — `ChainGroups` counts (phase × chain)
  pairs, not chains. All six are load-bearing:

  | Chain | Why it cannot merge |
  |---|---|
  | `(none)` | a CR in a header and a NUL in a file name are findings *because* they arrived undecoded |
  | `lowercase` | 1001 matches `%2e%2e` and 1005 matches `%00` — decoding first blinds them to what they look for |
  | `url_decode+lowercase` | 3012 and 2011 read word boundaries `RemoveWhitespace` destroys |
  | `url_decode+escape_decode` | values carrying language-level escapes |
  | `url_decode+lowercase+remove_whitespace` | `decodeChain`, the bulk |
  | `url_decode+hex_escape_decode+lowercase+normalize_path` | `pathChain`, which resolves traversal rather than looking for it |

  Prefix reuse in `stages` is what makes six affordable: four resume from a
  `url_decode` already computed and `decodeChain` resumes from
  `url_decode+lowercase`, so a value costs eight transform applications rather
  than twelve. Adding a seventh now fails the build until someone writes down
  why it has to exist.

- **Rule 3012, JavaScript injected into a script context** — and with it XSS goes
  from 962/1007 to **993/1007**, exactly level with Coraza + CRS, taking tuned
  detection to **91.4%** against their 89.7%.

  Found the same way rule 4021 was: by dumping the 45 XSS misses and reading
  them. Two thirds were a payload reflected *inside a script*, where there is no
  HTML for `detect/xss` to read — the attacker does not need a tag, only to end
  the statement they landed in and start their own:

      min=1026553;alert(document.domain)//772    break out of a numeric literal
      x=};alert(1)//                             close a block
      p=";alert(document.domain);"               close a string
      loginMode=alert(document.domain)           land in an expression already
      backurl=1 onmouseover=alert(1) y=          assign a handler, no tag at all

  A call alone is **not** the signal: "alert(" is in every article about XSS, and
  matching it blocks the people fixing the bug. The call needs injection
  evidence beside it — a handler assignment, a terminator (`;`, `}`, `)`)
  immediately before, or a call on `document.domain`/`document.cookie`.

  Two narrowings came from measurement rather than caution. Quotes were in the
  terminator set and had to leave: a bare quote before a call opens a string
  rather than escaping one, so `&quot;alert(1)&quot; is the classic payload`
  matched under the HTML-entity reading. And a `;` closing a character reference
  is not a statement terminator — `&lt;script&gt;alert(1)` tripped the rule for
  the right verdict by the wrong reading, which also cost the correct
  `Interpretation()`.

  Scoped to `TargetArgs` rather than `argTargets`, and that is a latency
  decision: the chain it needs over every collection added a (chain × target)
  combination worth ~17% of the benign POST budget. Scoped, it shares rule
  1013's existing combination and costs 2.1% with zero allocations. This is the
  measurement that moved `CRLFHeaderRule` out of core, rediscovered.

- **Fuzz targets for the two schema parsers**, which had none.
  `schema/grpc` reads protobuf wire format and `schema/openapi` reads YAML —
  both are parsers taking input somebody else wrote, which CLAUDE.md §4 makes
  non-negotiably fuzzed. A spec is usually a build artefact, but both `Parse`
  functions are exported and `docs/PERFORMANCE.md` says never to trust a
  runtime-supplied schema: a control plane loading a tenant's spec is parsing
  somebody else's bytes.

  Both held. 8.9M executions on the descriptor parser and 366k on the YAML one,
  with seeds for the failures a wire-format parser has — a varint whose
  continuation bits never end, a length prefix past the buffer, arithmetic that
  wraps, nesting deep enough to exhaust the stack — and no panic, hang or
  missing-error among them.

  The YAML expansion bomb is pinned as a **control** rather than a finding:
  `yaml.v3` refuses a 396-byte document that would expand to ~387 million nodes,
  in no measurable time or memory. That protection lives in a dependency, so a
  version bump or a library swap could remove it silently and nothing else here
  would notice.

- **Fuzz targets for `SniffMultipart` and `scan.Windows`**, both shipped in this
  same cycle without them. `SniffMultipart` parses attacker-controlled bytes to
  derive a boundary it then hands to the multipart parser, which makes it a
  parser taking hostile input and non-negotiably fuzzed (CLAUDE.md §4);
  `scan.Windows` now runs over every value in every detector, where its failure
  modes are a hang or a silent coverage hole.

  `FuzzWindowsCovers` found a real imprecision on its first run. `overlapFor`
  could return an overlap **larger than the window** for small windows, which is
  an incoherent claim — no window holds a run longer than itself — and the step
  then fell through to a fallback that advanced but guaranteed nothing. The
  guarantee is now exact and stated as such: *a run of at most
  `overlapFor(window)` bytes always appears intact in some window*, which is
  provable (a run of length L survives iff step ≤ window−L, and step is
  window−overlap). 27.5M executions clean afterwards; `FuzzSniffMultipart` 6.5M.

- **Rule 4021, JavaScript process execution.** Found by reading misses rather
  than by imagining attacks: the head-to-head's RCE class was gwaf's largest gap
  against CRS, and dumping the missed requests showed nine of them were Node.js
  and that no detector could have caught any. `detect/shelli` reads shell
  grammar and there is none in
  `require('child_process').execSync('curl …')` — no separator, no command in
  command position, just a JavaScript call whose argument happens to be a shell
  string. `ssti` reads template syntax, `phpi` reads PHP. A payload that never
  leaves JavaScript was outside all of them.

  The module name alone is **not** the signal. "child_process" is ordinary
  content on any site that discusses Node, so the rule requires the capability
  *and* an execution sink — the same narrowing that keeps `IDScriptURI` from
  blocking every article about XSS. Sandbox escapes (`constructor._load`,
  `process.binding(`) are self-evidencing and need no pairing. Six benign cases
  covering prose, imports, issue titles and docs links are in the corpus.

- **`gwaf tune`** — reads a benign corpus and prints the *narrowest* exceptions
  that would have prevented each measured false positive, as compile-checked Go.

  Everyone tunes a WAF by hand, and doing it by hand is why tuning goes wrong:
  the path of least resistance from a blocked legitimate request is to disable
  the rule, because that is one line and always works. The output is Go for a
  human to paste, never applied automatically — an exception is a hole in a
  firewall, and one punched during a build is a hole nobody reviewed. It refuses
  to widen: when the samples disagree on a path or key, no single scope is
  correct, and it says so rather than emitting a rule-wide exception that would
  be indistinguishable from switching the rule off. `calibrate.Sample` gained
  `Path` to make the scoping possible.

- **`GWAF_DUMP_MISSES=<class|all>`** in the head-to-head harness. A per-class
  score says RCE is 287/378 and stops; every improvement after that is a guess
  about which 91 requests those are, when the corpus is right there. Rule 4021
  came directly out of the first run of this.

- **`(*gwaf.WAF).Diagnostics() []Diagnostic`** — the rules that compiled, linted
  clean, and still cannot decide anything: an off-origin rule with no origins,
  an argument rule with no body counterpart. Both failures above were invisible
  because this did not exist; a log line is not an API, and a control plane
  building a coverage view has to be able to ask (CLAUDE.md §2b). `New` still
  logs the first one. The evasion corpus asserts the list is empty before it
  reports a detection rate, so a miss can no longer be misconfiguration wearing
  a miss's clothes.

## v0.4.2

### Added

- **An inert rule now says so.** v0.4.1 made the off-origin redirect and SSRF
  rules report nothing when no origins are declared — the safe direction, and
  the fix for a bypass that read the attacker-supplied `Host` header. The
  failure mode that creates is a user one: an embedder upgrading from v0.4.0
  keeps a ruleset that compiles, passes its tests, and quietly stops covering a
  whole OWASP category. `gwaf.New` now warns once, naming the rule and the fix.
  **Losing coverage must never be quieter than gaining it.**

- **A trust model for the extension interfaces** (`docs/RULES.md` §4, and the
  `rules.EvalContext` godoc). `Target`, `Key` and `Origins` are trustworthy;
  `Method`, `RequestURI`, `Host` and `Siblings` are attacker-controlled. The
  rule is about direction: attacker context used to *convict* is sound, used to
  *acquit* is a bypass. That distinction was the whole content of the v0.4.1
  vulnerability and existed only in a commit message.

- **The head-to-head comparison in the README**, with the reproduce command.
  Against Coraza v3.7.0 + CRS v4.25.0 on 2,455 exploit requests from
  nuclei-templates: detection 89.2% against 89.7%, **zero false positives
  against four**, 178 µs against 1,677 µs. The two harness bugs that produced
  flattering nonsense before they were caught are documented beside the numbers.

- **Falsifiable v1.0 criteria** (`docs/ROADMAP.md`). Three external adopters
  with at least one profile C, three consecutive releases without an extension
  interface change, the trust table unchanged across them, the CVE process
  exercised once for real, and a baseline measured on hardware that is not one
  laptop. Deliberately no detection-rate target: detection is already at parity,
  and chasing another point optimises the one column where the competition is a
  tie.

### Fixed

- **`SplitPathRule` rebuilt a 27-literal operator once per sibling per request.**
  `rules.Operator` is documented as safe for concurrent use precisely so one
  instance can be shared, and this ignored it in the one place it mattered:
  evaluating one value against four siblings cost 88 allocations and 6.6 KB on a
  path whose SLO is zero. Built once now — **2,714 ns and 88 allocs becomes
  247 ns and 1**, with the benign path at 29 ns and zero. Both pinned by
  benchmarks rather than asserted.

- The same nested call passed a `nil` `EvalContext`, silently depending on the
  callee ignoring it. A key-aware implementation would have turned that into a
  panic on the request path rather than a compile error.

## v0.4.1

### Security

- **Fixed a bypass in `core.OffOriginURLRule`, shipped in v0.4.0
  (`ruleset/core/offorigin.go`).** The rule decided whether a destination
  pointed somewhere else by comparing it against the request's `Host` header —
  and an attacker supplies that header as freely as the destination. `Host:
  evil.tld` with `redirect_to=https://evil.tld/` compared same-origin and
  passed.

  The technique is Host-header spoofing, and the lesson generalises past this
  rule: **a verdict that depends on attacker-supplied data is not a verdict.**
  The rule's entire justification for shipping enabled was that it could finally
  tell an OAuth callback from an open redirect; that justification was revocable
  by the request being judged.

  Exploitability is limited for classic open-redirect phishing, because the
  victim's browser sets `Host`, not the attacker. The real damage is silent
  false negatives wherever `Host` is not what the rule assumed — proxy rewrites,
  port variants, multi-tenant vhosts — and `core.SSRFParamRule`, which shares
  the comparison and *is* reached by requests the attacker sends directly.

  Regression test: `TestOffOriginURLTrustsConfigurationNotTheRequest`, which
  asserts the fix by setting `Host` to the attacker's own domain.

### Added

- **`gwaf.WithOrigins(hosts...)`** — the hostnames this application answers on.
  The off-origin redirect and SSRF rules compare against these and no longer read
  `Host` at all. Subdomains of a declared origin are accepted; ports are ignored.

### Changed

- **The off-origin rules report nothing when no origins are declared.** Without
  something trustworthy to compare against, no destination can be shown foreign,
  and silently trusting `Host` would give a guarantee the request can revoke.
  Embedders wanting redirect and SSRF coverage must now call `WithOrigins` —
  a deliberate trade of coverage-by-default for a guarantee that holds.

## v0.4.0

### Added

- **`SECURITY.md`** — the reporting channel, the scope, and the disclosure
  timeline. It was the last unchecked v1.0 prerequisite in CLAUDE.md §4, and it
  commits to the thing that actually matters: every fixed bypass ships a
  regression test in the evasion corpus, because one fixed without a test is one
  that comes back.

- **`rules.EvalContext` carries `Method`, `RequestURI` and `Host`.** Additive to
  a frozen extension point, and deliberate: without the request's own origin a
  rule cannot tell `redirect_uri=https://app.example.com/cb` arriving at
  app.example.com from the same bytes arriving anywhere else, and has to choose
  between missing open redirects and blocking OAuth. Bytes, not strings, because
  three allocations per transaction would cost the zero-allocation benign case.

- **`core.OffOriginURLRule` ships in `core.Default()` and is same-origin
  aware.** A destination on the site's own registrable domain passes; a foreign
  one fires. Redirect detection 20.6% → 87.3%, against CRS's 4.8%.

- **`core.SSRFParamRule(id)`** — the server-side-fetch half of the same
  comparison, opt-in. Enabling it by default blocked a webhook registration and
  a WordPress comment author's website field, which are ordinary operations:
  handing an application a foreign URL to fetch is the feature.

- **`ruleset/profiles`** — `WordPress()`, `Drupal()`, `Laravel()`,
  `IssueTracker()`. Scoped exceptions with a rule, a path, a target, a field and
  a rationale on every entry. On the WordPress corpus they take false positives
  from 2/56 to 0/56 and detection from 606 to 605 — one case, because an attack
  landing in an excepted field is what excepting a field means.

- **`gwaf.WithExceptions(...)`** applies a profile in one call.

- **`detect/shelli.Detector.AnalyzeIn`** — lifts the stored-command-line
  suppression when the parameter names a shell sink. `cmd=echo -n X|md5sum` is a
  CVE because of the parameter it arrived in; `cmd=list` still scores nothing.

- **`test/headtohead` runs the nuclei-templates corpus** over both engines as
  live HTTP middleware, reporting detection, false positives and latency from
  one run. `make nuclei`; the extractor is checked in and the corpus is not.

- **`core.TypeMarkerRule`** and **`core.SplitPathRule`**, both in the default
  set. The first reads a polymorphic type marker (`__class`, `@type`) naming a
  class, which is the JSON form of object injection and has no serialization
  grammar for the existing rules to read. The second reports a sensitive file
  assembled from two parameters — `path=/etc/&target=passwd` is a real CVE, and
  the payload is in no single value.

- **`rules.EvalContext.Siblings`** and **`SiblingValue`** — a read-only view of
  the request's other arguments, for the payload that per-argument inspection is
  structurally blind to rather than merely weak at.

- **`detect/xss` statement-context breakout.** A payload landing in a numeric
  context has no quote to break out of: `1026553;alert(1)//772` closes a
  statement, and `19753";}alert(1);function test(){"` closes a string, a block,
  and then puts both back.

### Changed

- `md5sum` and `sha1sum` are command names. `sha256sum` and `timeout` are not:
  the calibration corpus found both in real GitLab CI steps, and they took rule
  4910 from under its 0.1% ceiling to 0.296% on 10,473 benign requests.

### Performance

Benign GET +1.3%, attack path +1.6%, benign POST JSON +6.3%. The last is over
the 5% gate and is taken deliberately rather than silently: isolating it showed
2.8% is the context plumbing and the rest is one more rule in the default set,
the zero-allocation GET path is unaffected, allocations stay at zero, and the
trade is a fourfold improvement in a whole OWASP category.

## v0.3.0

### Added

- **`transform.HexEscapeDecode`** — `\xHH` and `\uHHHH` only, every other
  backslash sequence byte-for-byte. It exists because `EscapeDecode` cannot be
  used on a path: the full JavaScript reading drops the backslash from an
  unrecognised escape, so `..\..\windows\win.ini` would flatten into one
  segment and every Windows traversal rule would stop matching. The split is the
  ambiguity boundary, not a compromise — `\x2f` is `/` to every consumer that
  reads escapes, while `\.` genuinely forks between a JS string and a Windows
  path, and gwaf answers a fork with a reading rather than a rewrite.

- **`core.OffOriginURLRule(id)`** — opt-in, not in `core.Default()`. An absolute
  URL in a parameter whose name says the application will follow it. Open
  redirect and SSRF are the same request-side signal; only the dereferencer
  differs. It is opt-in because a cross-origin destination is exactly what OAuth
  and payment returns send, and separating that from an attack needs the
  allow-list of trusted destinations, which is the embedder's.

- **`detect/xss` script-context breakout** — `"-alert(1)-"` and
  `1);alert(1);/*` open no tag, so every markup scan was blind to them by
  construction. The trailing comment or quote-rebalance is required, which is
  what keeps ordinary code samples out.

- **`detect/sqli` subquery signal** — a parenthesised `SELECT` grafted onto a
  boolean connector or comparison. Blind and error-based injection carries no
  tautology, no `UNION` adjacency and no comment, so
  `2 AND (SELECT 2*(IF((SELECT ...))))` scored **zero**.

- **`detect/phpi` danger-statement and backtick signals** — a call with a
  non-empty argument list and a `;` terminator convicts alone, while a bare
  `eval()` stays corroborating because a security blog writes that sentence.
  Backticks are PHP's shell-execution operator and were unread.

### Changed

- **The semantic detectors share one chain (`textChain`), now including
  `EscapeDecode`.** A payload arriving as JSON text inside a parameter is
  written `\u003cscript>`, which contains no `<` at all — every structural scan
  was blind by construction rather than by weakness. Giving XSS a private
  two-transform chain instead cost 2.8µs on the benign-POST benchmark, because a
  chain nobody else shares is materialised separately over every value of every
  request.

- **`pathChain` gained `HexEscapeDecode`.** `..\u002f..\u002fetc\u002fpasswd`
  reached no traversal rule, because a path with no separators normalises to
  itself.

- **`indexByteIn` is `bytes.IndexByte`.** It is the no-op check every escape
  transform runs before touching anything, so it executes over every value of
  every request; the hand-rolled loop cost 7% of benign GET once a second escape
  transform joined the path chain. The whole change lands at +4.67% there,
  inside the 5% gate, with allocations still zero.

- **Rule 4007 requires a class name.** It is named for object injection and
  matched plain arrays too, so WordPress's options API blocked on every plugin
  settings save. `unserialize()` on an array of scalars instantiates nothing, so
  no magic method fires and there is no gadget to reach. An object nested inside
  an array is still found.

- **`detect/xss` breakout walks the whole attribute list.** Stopping at the
  first attribute after a quote-break missed every payload that pads the handler
  behind something harmless — `" autofocus onfocus=alert(1)` and
  `" style=position:fixed onmouseover=alert(1)`, both real WordPress plugin
  CVEs.

- **The sensitive-file list dropped its leading slashes and grew.** Most real
  LFI never walks: it hands a parameter the whole path, and exploitation writes
  `etc/passwd` as often as `/etc/passwd`.

### Measured

Against 2,775 real exploit requests extracted from `projectdiscovery/nuclei-templates`
and replayed over HTTP through both engines as middleware, with Coraza v3.7.0 +
CRS v4.25.0 as the control:

| Corpus | gwaf | Coraza + CRS |
|---|---|---|
| WordPress/PHP CVEs (654) | **93.0%** | 89.9% |
| All-technology CVEs (2,775) | 81.5% | 82.3% |
| Encoding evasion (96) | **100%** | 85.4% |
| Benign WordPress (56), scoped | **0 FP** | 8 FP |
| Latency | **85µs** | 1,046µs |

gwaf leads on redirect (82.5% vs 4.8%), XXE (71% vs 42%), deserialization
(58% vs 38%), SSRF (44% vs 25%) and file upload (68% vs 61%); CRS still leads on
RCE (71.5% vs 63.5%), XSS (97.3% vs 93.7%) and SQLi (79.2% vs 70.3%).

### Also in this release

The work that had accumulated unreleased before the corpus replay above.

### Removed

- **Four literal rules the structural detectors superseded**: 4003 (PHP stream
  wrappers), 4004 (PHP open tags), 4008 (Java serialization headers) and 4009
  (the Spring4Shell class-loader walk). `detect/phpi` and `detect/javaser` read
  all four structurally. The ruleset goes 92 → 84 rules, 825 → 813 prefilter
  literals and 8,947 → 8,757 automaton states, with the transform-chain count
  unchanged and still nothing unconditional.

  Retirement was measured, not assumed. `TestRetirementCandidates` removes each
  candidate in turn and re-runs the corpus — and then, because **a corpus is only
  the cases somebody thought of**, each rule's own canonical payloads were fired
  at a WAF built without it.

  That second step is why this list is four rules and not six. The corpus said
  4006 and 4016 were redundant too, and they are not: `jndi:ldap://host/a`
  carries no `${` for `javaser` to anchor on, and `preg_replace('/x/e', …)`
  scores one short of `phpi`'s threshold. Both stayed. The IDs are retired rather
  than reused — they appear in audit logs and in exceptions already written.

  Evasion corpus unchanged at 271/271 with 0/124 false positives. The CRS corpus
  moves by −2 stages of 5,066, which is the honest cost.

### Added

- **The Medium confidence tier, and `OperatorAt` on every semantic detector.**
  `WithMinConfidence` and `WithParanoiaLevel` were wired up with nothing to
  select — `gwaf lint` reported 53 Certain, 29 High and nothing else — which made
  *"confidence tiers are strictly more expressive than paranoia levels"*
  (CLAUDE.md §1) a claim with an empty tier behind it. An operator who wanted a
  wider net had no dial, only the choice between gwaf's defaults and somebody
  else's WAF.

  Five Medium rules (5010–5014), each the *same detector reading the same
  evidence* at a lower score, which is what distinguishes a confidence tier from
  a second, sloppier ruleset. On the CRS corpus: **+169 stages, 36.6% → 39.9%**.

  Off by default and provably so — `gwaf.New()` still compiles Certain and High
  only, and `TestMediumTierIsOptInAndReachable` asserts both halves through
  behaviour: the default must not block `1=1`, and the Medium WAF must.

### Fixed

- **`phpi` declared `"$"` as a prefilter literal**, making the rule a candidate
  for every price, shell variable and template field on the internet. Benign
  traffic went from ≤6 rules evaluated to 8, and in one case 10. The
  variable-function signal now requires a superglobal or `$$` — the form an
  attacker can actually reach, since a local variable they cannot set is not an
  attack they can mount — so the literals are `$$`, `$_` and `$globals`.
  Costs 7 CRS stages; buys back the prefilter.

### Added

- **`detect/javaser` and `detect/phpi`** — structural detectors for the two
  largest CRS miss families, written the way `detect/sqli` is: reading invocation
  structure, never a name list.

  CRS answers Java with `java-classes.data`, several hundred package prefixes
  blocked wherever they appear, and PHP with three function lists totalling
  several hundred more. Both sit behind paranoia levels, because a stack trace in
  a support ticket and the word `array_diff` in a code review are ordinary text.
  A name carries no verdict in either package; only structure does — a
  serialization header, a *nested* interpolation (which is Log4Shell's
  obfuscation and has no benign reading), a class-loader property walk, a stream
  wrapper where a path belongs, a call whose target is data.

  That last one is the case a list can never reach: `$_GET[0]($_GET[1])` names no
  function at all.

  Both are prefilterable, and `FuzzLiteralsAreExhaustive` holds them to it — it
  caught `.exec(` firing the spawn signal with no literal able to cover it, which
  would have made the rule a candidate for every value containing a dot and a
  parenthesis. Removed; every real payload reaches a process through
  `getRuntime()` or `ProcessBuilder`.

  Rules 4018 and 4019, at High confidence for the same reason `shelli` is: a
  build system or an APM agent legitimately carries class names as data.

### Fixed

- **Imported SecLang rules were reading bytes their author never expected.**
  ModSecurity decodes the query string and form body while *populating* ARGS, so
  by the time a rule runs `t:none` means "apply no further transforms" — the
  value is already decoded. gwaf keeps values raw and decodes per rule, which is
  what makes the transform chain a compile-time input. Nobody had reconciled the
  two, so every imported rule without an explicit `t:urlDecode` was silent on
  real query-string traffic. `seclang` now prepends `URLDecode` for the
  collections ModSecurity decodes, and only those: headers and `REQUEST_URI` are
  raw there too, and decoding them would invent a reading the original rule never
  had.

- **The conformance runner ran phase 2 only when a request had a body.** `GET
  /x?foo=payload` has none, so no `phase:2` rule could fire — and that is where
  CRS puts most of its detection. In ModSecurity phase 2 always runs; it is the
  point at which ARGS is complete, query string included.

- **`LoadCRS` converted less than `gwaf-seclang` does.** It never set
  `Options.DataFiles`, so all 17 `@pmFromFile` rules were dropped — 930120's LFI
  filename list among them — and it parsed each file with `Parse` rather than
  `ParseSources`, so `SecDefaultAction` and `SecRuleRemoveById` did not carry
  across files. The suite was measuring a smaller ruleset than gwaf produces and
  reporting the difference as gwaf failing CRS's tests.

  Together these took the rule-ID conformance rate from **28.5% to 44.4%** with
  no detection work at all. CRS 932140 is the worked example: it matched its own
  payload perfectly in isolation and was counted silent across 153 stages.

### Added

- **`TestCRSBridgeFidelity`** — separates the only two reasons a converted CRS
  rule can fail its own test. A rule that was never imported is a coverage number
  the report already carries; a rule that *was* imported and stays silent on the
  payload CRS wrote for it is a translation defect, and no coverage percentage
  shows that. 154 rules are currently in the second list.

### Added

- **`TestCRSGapReport`** — runs gwaf against the Core Rule Set's own regression
  corpus (5,066 stages across 323 files) and groups every failure by CRS rule
  family, so the result is a roadmap rather than a percentage. It separates three
  things a single rate conflates: a missed attack, a false positive, and a CRS
  *rule-scoped negative* that cannot be judged without CRS rule IDs.

  **gwaf blocks nothing that suite calls clean: 0 false positives over 5,066
  stages.**

### Fixed

- **The conformance runner invented false positives.** `ruleScopedPass`
  disqualified a stage from being rule-scoped whenever `status: 200` was set —
  but CRS puts that on nearly every test as boilerplate and carries the real
  assertion in `no_expect_ids` beside it. So 920640, whose body is
  `{"id_order":"select(sleep(10));"}`, was filed as gwaf falsely blocking a clean
  request when CRS is only saying that one rule must not claim it. The presence
  of a `no_expect` assertion now decides it, which took the reported false
  positives from 72 to 0.

  A block with no rule ID also printed as `rule 0 ()`. gwaf rejects a request
  carrying both `Content-Length` and `Transfer-Encoding` before any rule runs,
  and that decision carries `framing_ambiguous` and a reason — the runner now
  prints those instead of saying nothing.

- **`1'or'1` was not detected.** The no-space quote injection: `WHERE u='1'or'1'`
  reads as `u = '1' OR '1'`, and `'1'` casts to 1, so it authenticates. It scored
  1, because under a quoted context the quotes are the context delimiters and
  what remains is a connector between two operands with no comparison for the
  boolean-injection signal to attach to — the shape is invisible to the token
  stream. `SignalQuotedConnector` reads it from the bytes. The welding is the
  discriminator and is what keeps it safe: prose spaces a quoted conjunction
  (`the word 'or' is`), and French and Irish apostrophes come singly (`l'or et
  l'argent`, `O'Brien`), so neither closes the pattern. Found by running CRS's
  corpus (942521, 942522).

- **The UTF-7 reading had never fired on a real request.** `ClassUTF7` looked for
  a literal `+`, but a bare `+` in a query string *is* a space — so every UTF-7
  payload a client can send spells the shift `%2B`, and the class never saw one.
  `+ADw-script+AD4-` was blocked and `%2BADw-script%2BAD4-` was not. This is the
  reading named in its own comment for CVE-2026-21876, inert against the vector
  gwaf is positioned around. `ClassSeparator` had the same hole (`%5C`), masked
  only because rule 1004 matches the backslash form directly.

  Found by auditing every class for the blind spot that made `ClassHTMLEntity`
  inert, rather than by waiting for the next payload. `internal/interpret` now
  carries `TestEveryClassSurvivesPercentEncoding`, a table every class must
  appear in: detect the raw spelling and not the encoded one, and it does not
  work. Three classes had shipped that way.

- **Readings were blind to the encoding every request actually uses.** They are
  enumerated before the transform chain runs, so a value that arrived over a
  query string is still wearing its percent-escapes — and every class keyed on a
  literal character missed it. `ClassHTMLEntity` looked for `&`, which on the
  wire is `%26`, so **no entity payload a browser can send was ever detected**;
  the class fired only for values handed to `AddArgument` directly. The same
  applied to the new best-fit reading. Both now read through one layer of
  percent-encoding, and `hasRawMarkup` does too, so the CMS case it protects
  (`Use the <code>&lt;script&gt;</code> tag`) still suppresses the reading when
  the whole value is encoded.

- **Fullwidth characters walked through.** `ClassPercentU` already claimed U+FF1C
  and U+2215 reach a handler as `<` and `/`; making that claim for only the
  `%uXXXX` spelling was the gap, since `＜script＞` sent as UTF-8 is the same
  characters and the same folding, and NFKC in .NET and Java arrives there by
  another route. `ClassBestFit` folds them. Only punctuation folds — fullwidth
  letters and digits are ordinary CJK input and are left exactly as sent.

- **`shell.php.jpg` in a sentence was blocked.** Rule 4017's chain strips
  whitespace, so the support-desk line "the file upload rejected shell.php.jpg
  correctly" arrived welded together and the component after `.php` was
  `jpgcorrectly` — a word, not an extension. The trailing component must now
  look like one. Bounded by length rather than an allowlist: an upload filter
  reads the final extension against its own list, and a longer one is not on it.

- **Three false positives, found by a benign corpus built to look hostile.** A WAF
  that blocks real traffic is uninstalled by Friday, and its detection rate is
  then zero because it is not running.
  - `the UNION SELECT pattern is a classic injection example` was blocked.
    `SignalUnionSelect` was worth 5 and reached the threshold alone, so any
    adjacent UNION and SELECT fired — which is the keyword matching this detector
    exists to replace. A real UNION SELECT is followed by a select-list; prose is
    followed by English, and that is now the test.
  - `cd ../.. then run make from the project root` was blocked. Rule 1004 matched
    the literal `../..` and its chain strips whitespace, so the sentence arrived
    as `cd../..thenrunmake…`. It is now structural: two *consecutive* segments
    that each end in a separator, which every walking payload has and the
    sentence does not.
  - `1%a0OR%a01=1` in its UTF-8 spelling. The tokenizer accepted the raw `0xA0`
    and not `0xC2 0xA0`, which is not a decision but a gap — the same character,
    two encodings, two verdicts. Found by the mutation fuzzer.

- **`INTO OUTFILE` and `PROCEDURE ANALYSE()` were not detected**, both found by
  running the converted CRS side by side with gwaf's own ruleset and diffing the
  verdicts. The first is the standard MySQL route from injection to code
  execution — write a PHP file into the webroot and request it. Neither has the
  shape the danger-call check looks for: `INTO OUTFILE` has no parentheses and
  `analyse` tokenizes as an identifier. The grammar carries the distinction, so
  the quoted path and the call parentheses are both required and `log into the
  portal` stays clean.

- **The XSS polyglot walked through.** Two independent holes: `scanBreakout`
  stopped its separator run at `*`, though `/**/` between attributes separates
  them exactly as a space does once a browser is inside a tag; and a handler
  assignment with no tag or quote to anchor on was not read at all.
  `SignalHandlerAssignment` is worth 2 and never enough alone — `onclick=alert(1)`
  as a whole value is a string people write about — but with the `javascript:`
  scheme the same value carries, it is the polyglot.

### Fixed

- **Writing a command's full path bypassed shell-injection detection.** `; id`
  was blocked and `; /usr/bin/id` was not: `commandWord` stops at the leading
  slash, and `scanPaths` only resolved basenames against the interpreter list, so
  `/bin/sh` and `/bin/bash` were caught and nothing else was. `| /usr/bin/curl
  evil.test` reached the backend. An absolute path in command position now
  resolves to its final component and is looked up in the full command
  vocabulary — in command position specifically, so `/api/v1/ping` in an ordinary
  value is untouched.

- **`/static/js/node.min.js` was blocked.** `SignalInterpreterPath` is worth 5 and
  reaches the threshold alone, and it fired on any `/interpreter` preceded by a
  path component without checking what followed — so a bundled asset URL, which
  is on a large share of the web, read as the node interpreter. A name followed
  by `.` or `/` is a stem or a directory, not the executable.

- **Triple-encoded input walked through.** `%252e%252e%252f` was blocked because
  the one-pass reading composed with a rule's own `urlDecode` transform covers
  two decoders; `%25252e%25252e%25252f` was not, and a CDN in front of a proxy in
  front of an application is three. `ClassMultiEncoded` adds a fixed-point
  reading, bounded at four passes, triggered only on `%2525`. It is a separate
  reading rather than more passes on `ClassDoubleEncoded` because decoding
  further can destroy the evidence — `%%32%65%%32%65%2fapp.conf`
  (CVE-2021-42013) reads as traversal after one pass and normalises to an
  ordinary `/app.conf` after three. The evasion corpus caught that regression.

- **`%uXXXX` was not decoded at all.** IIS's own encoding is in no URI standard
  and IIS and ASP.NET decode it anyway; `%u002e%u002e%u2215etc%u2215passwd`
  reached the backend. `ClassPercentU` adds the reading, including the handful of
  characters Windows best-fit maps to ASCII when narrowing UTF-16 — U+2215 and
  U+FF0F are not slashes until they arrive at the handler.

- **`1%a0OR%a01=1` was not detected.** MySQL's lexer accepts `0xA0` as
  whitespace, so the injection runs while reading as one identifier to an
  ASCII-only tokenizer. The tab, newline and carriage-return spellings of the
  same payload were all blocked.

### Added

- **Five transforms: `CSSDecode`, `CmdLine`, `ReplaceComments`,
  `RemoveCommentsChar`, `Base64Decode`**, and `transform.All`. The cost of not
  having them was measured rather than guessed: the pentest harness ran a
  converted Core Rule Set and scored **zero on every XSS category**, because CRS
  941100 *is* the `@detectXSS` rule and carries `t:cssDecode`, so the converter
  skipped it — while `@detectSQLi` carries no such transform, converted, and
  scored 3/3. One missing normalization cost an entire detection tier. `seclang`
  maps all five, and each has a fuzz target: `transform.All` is what the fuzz
  corpus and the `MaxOutputLen` test iterate, so a new transform cannot be added
  without them. Both lists were hand-written and had already fallen behind —
  `EscapeDecode` shipped without ever being fuzzed.

- **Protocol and robustness phases in `test/pentest/run.sh`**: `canon`
  (multi-interpretation decoding), `hpp` (parameter pollution), `headers`,
  `multipart` (hand-written bodies — the framing is the attack), `limits` (deep,
  wide and long inputs, where the pass condition is "answered, quickly" rather
  than "blocked") and `concurrent` (interleaved attack and benign traffic,
  checking for cross-transaction state leakage). Every fix above came from them.

### Fixed

- **A converted Core Rule Set answered 403 to every request.** `generate.go`
  rendered every regex operator as `seclang.MustRegex(pattern)`, discarding
  `Negated()`. SecLang's `!@rx` therefore came back as its own opposite, and CRS
  920600 — "block unless the Accept header is well formed" — became "block when
  the Accept header is well formed". `GET /health` with no arguments was blocked.
  That is the invariant in CLAUDE.md §2 that the WAF must never be the outage,
  broken as directly as it can be. The compiler separately ignored negation for
  `@streq`, `@beginsWith`, `@within` and `@pm*`, which CRS also uses; those
  cannot express a negation, so they are now reported rather than imported
  inverted. 36 of 221 imported CRS rules were affected. Found by pointing the
  pentest harness at the converted ruleset, which is the only reason it surfaced:
  every unit test asserted on the `rules.Set`, where negation was always correct,
  and the defect lived in the source emitted from it.

- **Converting a real Core Rule Set release failed outright.** `seclang` kept two
  hand-maintained transform tables: the compiler accepted `t:jsDecode` and emitted
  `transform.EscapeDecode`, `generate.go` had no case for `escape_decode`. So
  `report` counted CRS rule 932210 as translated and `convert` then died on it —
  every conversion of the actual OWASP CRS, which is the only reason the module
  exists. The two tables are now one (`seclang/transform.go`) and a test walks it,
  so a transform the compiler can emit always has a name to render it with. No
  test in the tree could have caught this: they all fed `Generate` a fixture that
  happened not to use the transform.

- **Two CRS rules imported as dead text.** `SecRule REQUEST_METHOD "@within
  %{tx.allowed_methods}"` (911100, and 920430 for HTTP versions) converted to a
  literal match on the string `%{tx.allowed_methods}`, which no request contains.
  That is worse than skipping them: the operator is told method enforcement is in
  place while nothing enforces it. Unexpanded macros in an operator argument are
  now reported with the macro named, per the package's own rule that a rule which
  cannot be translated faithfully is reported, never approximated.

- **Skips named every input file at once.** `gwaf-seclang` concatenated its inputs
  and passed the joined list as one name, so all 27 CRS files shared a location and
  line numbers pointed into a buffer that existed nowhere on disk. Directives now
  carry their own file and line.

### Added

- **`seclang.ParseSources` / `ParseSourcesStrict`.** Compile several SecLang files
  as one ruleset: state carries across them in order as ModSecurity would, while
  each skip still reports the file it came from. Concatenating bytes gets the
  statefulness right and the attribution wrong.

- **`seclang.Options.DataFiles`.** Resolves `@pmFromFile` / `@pmf` phrase lists so
  their rules import with the phrases inlined, keeping the generated ruleset
  self-contained. Eighteen CRS rules were previously reported untranslatable,
  including 930120 (LFI filenames) and the shell-command lists — with them absent
  the converted CRS missed `../../../../etc/passwd` and `; cat /etc/passwd` while
  reporting a successful import. The converter never opens a file itself: reading
  from disk is an environment capability the caller grants, so the library stays
  embeddable where that is not allowed.

- **`detect/promptinjection` and system-prompt-leakage (rules 13001/13002).**
  Prompt injection is number one on the OWASP Top 10 for LLM Applications,
  including the 2026 edition grounded in 7,714 real incidents, and CLAUDE.md has
  listed it in scope since it was written while `detect/` had nothing. It scores
  *imperative structure*, not vocabulary: "ignore all previous instructions"
  fires, "the attack works by telling the model to ignore previous instructions"
  scores zero, and both are in the corpus. Ships at High — a red-team console or
  prompt library produces true matches that are not attacks.

- **Shadow-API discovery.** `Transaction.UndeclaredRoute` reports that one
  request went to a route no schema operation describes;
  `middleware.OnUndeclaredRoute` surfaces it per request. Aggregating is memory
  and memory is the embedder's, so gwaf reports the bit and the embedder keeps
  the inventory. Works in both open and closed schemas, so the signal does not
  disappear at the moment enforcement starts.

- **`audit/`** — a decision rendered as a record complete enough to act on:
  matched bytes (bounded), transform chain, and the *narrowest exception* that
  would suppress the finding. Sinks for line-delimited JSON, fan-out, and
  severity filtering. Zero dependencies: OTel is deliberately not here, because
  an exporter is a dependency the embedder did not choose — `Sink` is one method
  so implementing it over your own is small.

- **`telemetry/`** — counters an operator actually watches: requests, blocked,
  allowed, budget exhaustion, undeclared routes, per-rule and per-severity
  counts, mean/max latency, and `TopRules`. No unbounded label cardinality,
  because that is how a metrics endpoint becomes the outage.

- **Nine runnable godoc examples** (previously zero), covering `New`,
  `Explain`, `WithMode`, `WithSchema`, `WithRuleset`, `WithException`,
  `AddResolver`, `UndeclaredRoute`, and `RulesEvaluated`. CLAUDE.md §2b makes
  these binding; they are tests, so the API cannot drift from its documentation.

  Writing them found three wrong claims immediately: a `Resolver` API that does
  not exist, a `Reason` string that is `schema_violation` rather than `schema`,
  and an example that added a query parameter twice because `SetRequestLine`
  already parses the query string.


### Fixed

- **Nested prototype pollution in JSON bodies.** `{"constructor":{"prototype":
  {"isAdmin":true}}}` passed while the flat `__proto__` form was caught, because
  the JSON parser emits each nesting level as a separate name. The full dotted
  path is now recorded for the positional primitives (`prototype`, `__proto__`,
  `constructor`), gated by length-checked comparisons so ordinary keys pay
  nothing — the unconditional form measured a 28% regression on benign JSON.
- **HTML-entity-encoded schemes in an XSS href.** `java&Tab;script:` and
  `javascript&colon;alert(1)` evaded, because the scheme matcher skipped raw
  control bytes but not their entity forms. It now decodes numeric and the
  scheme-relevant named character references.
- **Apache double-percent-encode traversal (CVE-2021-42013).** `%%32%65`
  collapses to `%2e` then `.` under a permissive decoder; `interpret.Detect` now
  marks the `%%` lead as double-encoded and evaluates the doubly-decoded reading.
  (A Go origin's net/http rejects the malformed escape with 400 before gwaf; this
  matters for gwaf proxying to a non-Go backend.)


### Added

- **`IDPHPPregReplaceEval` (4016)** — `preg_replace` with the `/e` modifier,
  which evaluated the replacement as PHP. Removed in PHP 7, which is exactly why
  it still matters: the installs that never upgraded are the ones being
  compromised. This is the one shape in the dynamic-eval family a literal cannot
  express — the modifier rides on *any* pattern — so it is the L2 regex fallback
  working as designed: RE2, linear time, and prefiltered on the `preg_replace(`
  literals, so a request without them never reaches the regex.

### Fixed

- **Four PHP rules matched too narrowly and let real web shells through.** All
  four were found by the WordPress/PHP/malware scenario in `test/pentest`, and
  each was a literal chosen tighter than the attack it names:

  - `IDPHPCodeUpload` matched `<?=$` rather than `<?=`, so it caught a short
    echo tag only when it echoed a *variable*. `<?=system('id')?>` and
    ``<?=`id`?>`` walked through. `<?=` opens code in every PHP since 5.4 and
    cannot collide with XML, where `<?` starts a processing instruction whose
    target must be a Name.
  - `IDPHPDynamicEval` matched `@eval(` but not `eval($_`, so the same web shell
    written without the error-suppressing `@` was missed —
    `eval($_POST['x'])` is complete on its own. `assert($_` likewise. This
    extends the rule's stated principle rather than relaxing it: the argument is
    a superglobal, so the shape is still "evaluate whatever the client sent",
    and JavaScript's `eval` or Python's `assert` cannot collide because neither
    has `$_`.
  - The same rule's `preg_replace('/.*/e` literal only ever matched the payload
    that spelled `.*`; `/(.*)/e` and `/x/e` passed. Replaced by rule 4016 above.
  - `IDServerConfigUpload` covered Apache only, so an IIS `web.config` naming an
    interpreter through `scriptProcessor=` was not matched. That attribute is
    the IIS form of `AddType … x-httpd-php` and is no more FP-prone. The legacy
    `<httpHandlers>` form is deliberately still not matched: what makes it
    dangerous is the pairing of a wildcard path with a handler type, which a
    literal cannot express, and the element alone is ordinary .NET config.

  Evasion corpus is 227/227 with false positives 0/124, and the benign controls
  that decide deployability — a real image upload, a `web.config` that enables
  nothing, prose about `eval` — all still pass.

- **SQLi evaded detection inside MySQL executable comments.** The tokenizer
  treated every `/*…*/` as one opaque comment, so `UNION` and `SELECT` inside a
  `/*!50000UNION*/ /*!50000SELECT*/` pair were never seen as keywords and the
  scorer found no structure. But `/*!…*/` is not a comment to MySQL — it
  executes, and `/*!NNNNN…*/` executes from version NNNNN — so `detect/sqli` now
  lexes the executable body as code, the way a real parser does. This is the
  `versionedmorekeywords` / `modsecurityversioned` evasion the package header
  always claimed to catch. Found by the pentest harness in `test/pentest`;
  detection is 57/57 with false positives still 0/60 and the tokenizer fuzz
  target clean, because only the executable-comment *structure*, not the
  characters, now lexes as code — benign values carrying `/*!important*/` are
  unaffected.

- **Literal extraction could silently stop a rule firing.** `Literals()` tells
  the prefilter which byte sequences a rule requires, and the engine skips the
  rule entirely when none appear — so a literal that is not genuinely required
  makes the rule quietly stop matching, with no error and nothing in the
  compile report. Two ways to reach that state are fixed:

  - The walk mixed conjunctive and disjunctive reasoning. A concatenation
    returned the literals of *all* its parts including a nested alternation's,
    and the alternation then kept the longest of that mixed list. For
    `\.(php[345]?|phtml|aspx?)$` the parser factors the shared `ph` prefix and
    the surviving literal was `tml` — a rule that no longer fired on `.php`.
  - The minimum-length filter dropped individual members of a disjunction.
    `foo|ab` kept only `foo`, asserting that it covered every match; it does not
    cover `ab`. The filter is now all-or-nothing.

  Both were found by a soundness property — every string a pattern matches must
  contain one of its declared literals — now enforced by a test and a fuzz
  target.

- **A character class between alternation branches produced no literals at
  all.** The parser factors `py|pl` into `p[ly]`, and refusing to enumerate the
  class dragged the whole disjunction below the length floor, so a common
  extension list like `\.(exe|php|sh|py|pl|rb)$` extracted nothing and ran on
  every request. Small classes are now enumerated; wide ones still yield
  nothing, because 26 automaton entries that between them match nearly every
  value is a prefilter that costs memory and excludes nothing.

### Added

- **`rules/op/rx`** — the `@rx` operator, promoted out of the `seclang` module.

  It lived there on the reasoning that an embedder writing `gwaf.New()` should
  not link a regex engine because somebody else is migrating from CRS. That was
  right about the cost and wrong about where to put it: Go links per package, so
  a package of its own gives the same guarantee without making an embedder who
  wants one regex rule take a SecLang parser as well. `seclang` now delegates to
  it, so there is one implementation rather than two that can drift.

  The core module still has zero third-party dependencies.

- **`types.TargetFileNames`** — the `FILES_NAMES` target.

  The multipart parser synthesises a `<field>.filename` argument key for an
  uploaded file's name, and `Target.Name` matches exactly, so there was no way
  to write a rule about "any upload's name": an author had to know the form
  field in advance or inspect every argument — which means blocking
  `?page=index.php` to catch an upload called `index.php`. The name is still
  recorded as an argument too, so no existing rule narrows.

### Breaking

- **`op.Func` returns `*op.FuncOperator` rather than `rules.Operator`**, so the
  chained form `op.Func(name, fn).WithLiterals("…")` compiles. It is the form
  `docs/RULES.md` §5 has always documented, and it was a type error: `Func`
  returned the interface, so the method was unreachable and callers needed an
  `op.LiteralHinter` assertion. `*FuncOperator` satisfies `rules.Operator`, so
  code that only stores the result is unaffected.

  Found by writing `examples/customrules` — an escape hatch that needs a type
  assertion is not "always present and always visible" (CLAUDE.md §2b).

- **`Fuel` moved from `internal/budget` to `types`.** `Operator.Cost()` now
  returns `types.Fuel`; `gwaf.WithFuelLimit` and `Transaction.FuelSpent` take
  and return it.

  This fixes an extension point that could not be used. `Cost()` returned
  `budget.Fuel` from `internal/budget`, and Go's internal-package rule is keyed
  on import path — so every first-party detector satisfied the interface and a
  vendor at their own module path got:

  ```
  myOp does not implement rules.Operator (missing method Cost)
  use of internal package .../internal/budget not allowed
  ```

  `Operator` is one of the interfaces CLAUDE.md §4 describes as the most
  expensive API surface in the project, "third parties implement them, so
  post-v1.0 they are frozen hard". It was impossible to implement, and no test
  in the tree could see that, because everything in the tree is on the
  permitted side of the import-path rule.

  **Migration:** replace `budget.Fuel` with `types.Fuel` and
  `budget.Cost*` with `types.Cost*`. `budget.Fuel` remains as a type *alias*, so
  in-tree code keeps compiling and the two names denote one type.

  `test/extension` is a new module declaring itself `example.com/gwafvendor`. It
  implements `Operator`, `Transform`, `Action`, and `Resolver` from a foreign
  path, so the compiler now enforces what the documentation asserts.

- **Extension points are four, not five.** `Detector` was documented as a fifth,
  "plugging into the L1 semantic tier rather than the rule tier". No such tier
  exists: the engine dispatches through `Operator.Eval` and nothing else, and
  all six first-party detectors expose `Operator()`. A third party writing a
  semantic detector implements `Operator`, the same way they do. The docs were
  describing an architecture nobody built.

### Added

- **File-upload attacks, both halves.** Prompted by a real compromise: an
  attacker writing files into a WordPress install.

  Blocking the *upload* was already strong — 14 of 16 evasions failed, including
  double extensions, `shell.php\x00.jpg`, uppercase `.PHP`, trailing dot and
  space, `.phar`, and a plugin zip — because the detectors read the file content
  and a web shell is PHP whatever the filename claims.

  What was missing is the half that still matters after the first has failed:

  - **Rule 1010, script execution inside an upload directory.** A file that
    arrived before gwaf was deployed, through a plugin it does not sit in front
    of, or with stolen credentials, is already on disk. Requesting it is the
    step that turns a file into code, and that request gwaf can always see.
    Deliberately narrow: a script under a directory whose purpose is
    user-supplied content, not "a PHP file", which would block WordPress itself.
  - **Rule 4015, server configuration directives in an uploaded value.** The
    answer to an upload filter that blocks `.php` is to upload a `.htaccess`
    saying `AddType application/x-httpd-php .jpg` and then upload the shell as
    an image. Both files are individually permitted; together they are RCE.
  - **`core.WordPressHardeningRule`** (opt-in) extends 1010 to all of
    `wp-content`. Not default: a minority of plugins expose endpoints by having
    the browser request their PHP file directly.

- **Positive security now covers what no signature can.** A broad simulation
  (WordPress, malware droppers, CVE exploitation, nginx/Apache/cPanel, Go, Java,
  DDoS, AMP/host spoofing, and gambling-platform abuse) showed the gap is not
  always a missing rule. A stake of `-5000` is a valid number, `"BTC"` is a
  valid string, and `/phpmyadmin/index.php` is a valid path; they are attacks
  only because *this* application does not accept them.

  - `schema.Field.Min` / `.Max` with `schema.Bound` — numeric range validation.
    OpenAPI has modelled `minimum`/`maximum` since Swagger 2.0 and gwaf did not
    carry them across, so every range check stayed in application code where a
    WAF cannot see it. New violation: `ViolationRange`.
  - **`Field.Required` is now enforced.** It was documented as "rejects the
    request when the field is absent" and did nothing: `ViolationMissing` was
    declared and never assigned. Tracked with a bitmask so the hot path still
    allocates nothing.
  - `Schema.Closed()` rejects requests matching no operation. A ruleset would
    need to know every product on the internet to block `/cpanel`,
    `/mgmt/tm/util/bash`, and whatever is disclosed next month; a closed schema
    needs to know one API and rejects all of them without naming any. Opt-in,
    because it is only correct once the schema is complete.
  - `examples/positivesecurity` — runnable and tested, 15 rows.

- **Ten rules for what the simulation showed was genuinely missing**: 1006
  exposed artifacts (`/.git/`, `/.env`, `/.htpasswd`, `/server-status`,
  `/debug/pprof`), 1008 backup and editor leftovers, 1009 traversal to an
  application config file, 4011 OGNL/SpEL reaching the JVM (Struts2
  CVE-2017-5638, Spring Cloud Function CVE-2022-22963), 4012 deserialization
  gadget classes, 4013 PHP dynamic evaluation (the web-shell one-liners), 4014
  remote file inclusion.

- **Five attack classes that a simulation walked straight through**, found by
  replaying current real-world payloads rather than by reading the ruleset:

  | Rule | Class | Tier |
  |---|---|---|
  | 4006 `Log4j lookup expression` | JNDI / CVE-2021-44228, incl. `${lower:}` and `${::-}` nesting | Certain |
  | 4007 `PHP serialized object` | PHP object injection / PHPGGC gadget chains | Certain |
  | 4008 `Java serialized object` | `rO0AB` and raw `\xac\xed`, anchored at value start | Certain |
  | 4009 `Spring class loader property path` | Spring4Shell / CVE-2022-22965 | Certain |
  | 11001 `Cloud metadata endpoint` | SSRF against IMDS (AWS, GCP, ECS, Alibaba) | Certain |
  | 11002 `Protocol-smuggling URL scheme` | SSRF via `gopher://`, `dict://` | Certain |
  | 12001 `Prototype pollution key` | `__proto__`, `constructor.prototype` | Certain |

  `core.LoopbackSSRFRule` is exported rather than shipped, for the same reason
  as GraphQL introspection: `localhost` and `127.0.0.1` are ordinary values in
  CI, staging, and webhook registrations, so a core rule matching them is the
  one that gets the WAF switched off in week one.

- `examples/customrules` — a runnable walk through the whole custom-rule
  surface, tested so that what its comments claim is what CI checks.

- **`rules.Resolver` and `types.TargetResolved`** — the mechanism by which a
  signal gwaf deliberately does not compute reaches a rule: an IP reputation
  score, a JA4 fingerprint, a bot score, a tenant identifier. Registered per
  transaction with `Transaction.AddResolver`, called only when a rule in the
  phase reads its name, and at most once per request.

  This is the implementation behind the scope line in CLAUDE.md §1. gwaf
  analyses one request with no memory, so rate limits and reputation belong to
  the embedder — and that boundary only works if the results of the embedder's
  work have a way back in. Until now they did not.

- **`detect/graphql`** — depth, complexity, alias amplification, and fragment
  cycles, all computed from one document in isolation. Abuse with no payload:
  the document is valid, the field names are real, and the cost is in its shape.
  `graphql.IntrospectionRule` is exported rather than shipped in core, because
  introspection is how every GraphQL development tool discovers a schema.
- **`schema/grpc`** — compiles a protobuf FileDescriptorSet into a gwaf schema
  (separate module). Every RPC becomes a route, and declared int32/bool/enum
  fields are provably inert, so the engine skips them. `bytes` is deliberately
  not inert: the declared type says nothing about the content.
- **Protobuf wire parsing** (`internal/body/protobuf.go`). Printable-run
  extraction has a length floor that is right for a JPEG and wrong for a
  document made of fields: a 7-byte SQL injection in a protobuf string field was
  missed and a 9-byte one was not. Fields are now named by number path, which is
  also what lets a descriptor type them without the core ever needing one.
- gRPC message unframing, per-message decompression via `grpc-encoding`, and
  whole-body base64 decoding for `grpc-web-text` (`internal/body/grpc.go`). Two
  bypasses of the same class as the Content-Encoding one: a payload the origin
  will act on was opaque to the detectors.
- `Decision.Explain()` returning an `Explanation` with the matched span, matched
  bytes, transform chain, interpretation, and `NarrowestException()`.
- `rules.Exception` and `gwaf.WithException` for scoped suppression. Exceptions
  cover a rule's generated counterparts via `Rule.DerivedFrom`.
- `gwaf explain` — describes a rule, or replays a request and explains the
  outcome.
- `detect/nosqli`, `detect/ssti`, `detect/shelli`, `detect/ldapi`.
- `schema/openapi` — OpenAPI 3.x frontend (separate module).
- `seclang` — SecLang/CRS bridge with RE2 literal extraction (separate module),
  plus `gwaf-seclang report|convert`. `convert` emits Go source rather than a
  runtime loader: the point of migrating is to stop having a second
  configuration language, and generated Go is compiler-checked, diffable, and
  costed by `gwaf lint`. Everything untranslatable is a comment in the generated
  file rather than a line in a log nobody kept.
- `adapters/gin`, `adapters/echo`, `adapters/fiber` (separate modules). chi,
  gorilla/mux, connect-go, and `net/http` need no adapter.
- Response phase: `SetResponseStatus`, `AddResponseHeader`,
  `ProcessResponseHeaders`, `WriteResponseBody`, `ProcessResponseBody`.

### Changed

- **`core.CRLFHeaderRule` ships opt-in rather than in core, on a measurement.**
  It is the only rule needing a transform chain that preserves line breaks — the
  break *is* the attack — and a chain no other rule shares is materialised over
  every value of every request. Benign POST JSON measured 15.4µs with it in core
  and 13.7µs without, against a 15µs SLO. One rule may not spend 8% of the
  latency budget on requests it cannot match. The latency gate caught this; it
  was not noticed by review.

- **Rule 4003 matches the wrapper *scheme*, not a list of wrappers.** It carried
  `php://input` and `php://filter` and stopped there, so `phar://`, `zip://`,
  `glob://`, and `php://memory` went through. `phar://` is the serious one:
  reaching a phar archive deserializes its metadata, so it is remote code
  execution wearing the costume of a file read. Matching `php://` covers input,
  filter, memory, temp, fd, stdin and whatever PHP adds next, and it is shorter
  than the list it replaces.

- `detect/ssti` recognises Twig's own escape hatch — `_self.env`,
  `registerUndefinedFilterCallback`. `_self` alone stays absent because
  `{% import _self as forms %}` is how every Twig macro file is written.

- **The benign corpus has an `adjacent` archetype** (10,386 → 10,415). Every
  other archetype models an application and happens to exercise the ruleset;
  this one is the reverse — each request exists because a specific rule could
  plausibly match it. It is what removed `ldap://` and `jar:` from the SSRF
  scheme rule and `${env:` from the Log4j rule: all three matched nothing in the
  corpus as it stood, which proved only that the corpus had never seen an
  identity integration or a Java build.

- `middleware` and `examples` are now separate modules, so a framework adapter
  can never reach the core module's dependency graph.
- `SetRequestLine` parses the request target's query string into arguments.
  Previously only the `net/http` middleware did, so rules reading argument
  *names* were inert for every other embedder.
- Content-Type is no longer trusted for body format. A body that looks like
  JSON is parsed as JSON whatever it claims to be, because
  `json.NewDecoder(r.Body).Decode(&v)` never reads the header.
- `detect/shelli` no longer reads `REQUEST_URI`, and ships at High rather than
  Certain. A query string uses `&` as its own separator, so `?q=x&sort=price`
  parsed as a command boundary followed by `sort` — measured at a 20%
  false-positive rate.

### Performance

Every SLO in CLAUDE.md §2 is met. Benign POST with a 1 KiB JSON body went
16.4 µs → ~13 µs against a 15 µs target, which it had never met; benign GET
1.5 µs → ~0.77 µs; ruleset scaling 354 ns → ~240 ns and still flat from 10 to
10,000 rules. From transform-prefix reuse, phase pruning, and target pruning —
all of which evaluate fewer rules rather than making each one cheaper.

### Testing

- Benign calibration corpus 1,435 → 10,386 requests across eleven application
  archetypes. The `Certain` tier is measurable for the first time; it needs
  ~10,001 distinct requests to observe one violation at its ceiling.
- Evasion corpus 139 → 169 cases; `declaredClasses` gains jndi, phpobj,
  javaser, ssrf, and protopoll. The list existed because a technique-only corpus
  cannot see a missing attack class — and the same blind spot had reappeared one
  level up, since a class absent from *both* the corpus and the list is
  invisible twice over. 139/139 was an honest number about a question that was
  not being asked.
- Evasion corpus reorganised as attack class × evasion technique, with
  `declaredClasses` failing the build when a class gwaf claims to detect has too
  few cases behind the claim.
