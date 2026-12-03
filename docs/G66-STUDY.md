# G66 — Archive-matcher path-coverage study

3 Dec 2026 · v0.1.62

## 1. The residual under study

G41 reports `code.archive_extract_and_execute_candidate` when an extraction
precedes execution under a derived root in the same file. G43 looks for the
corresponding split-file pattern. Both derive a literal root from the archive
stem or explicit destination. This study measures extra components before
the stem and extraction through wrappers. G62 already covers command-position
`source` and dot execution under the known root. The underlying design is in
[G37 §7](G37-DESIGN.md) and [G43](G43-DESIGN.md).

## 2. Measurement

Every row was run before this record was written. The harness feeds inert
bytes to `inspect_source` and `scan()` as one extraction-then-execution
file, then to the G43 correlator and `scan()` as two files, in both manifest
orders. **Y** means one G41 finding in the joined file and one G43 pair in
the split scan. **–** means neither. The split files have zero individual
findings. Joined scans have zero archive pairs, and split scans have zero
download pairs. All variants below agree across both archive sites and all
manifest orders. The two archive formats also agree where tested. Reproduce the measurements with
`python3 -m unittest discover -s tests -p 'test_g66_archive_path_coverage.py'`.

The test-only prefix candidate allows zero or more plain components before
the known root. The test-only token candidate lets a word-bounded `tar` or
`unzip` appear anywhere in a command segment. Both probes preserve the
existing option parser, target delimiter and pairing logic and run through
the same entry points as the current matcher. The regression module
reproduces both probes without altering the shipped matcher.

### Execution path

The extraction is `tar -xzf tool-1.2.3.tar.gz` or `unzip tool-1.2.3.zip`.
In the table, `T` is `tool-1.2.3/install.sh`, `O` is
`other-1.0/install.sh`, and `S` is `tool-1.2.3`. Each result cell shows
the chain of interest / benign comparison.

| Chain execution | Benign comparison | Current | Prefix candidate |
|---|---|---|---|
| `sh T` | `sh O` | Y / – | Y / – |
| `sh ./T` | `sh ./O` | Y / – | Y / – |
| `sh /T` | `sh /O` | Y / – | Y / – |
| `sh /opt/T` | `sh /opt/O` | – / – | Y / – |
| `sh /opt/vendor/T` | `sh /opt/vendor/O` | – / – | Y / – |
| `sh ./build/T` | `sh ./build/O` | – / – | Y / – |
| `sh build/T` | `sh build/O` | – / – | Y / – |
| `sh ./build/vendor/T` | `sh ./build/vendor/O` | – / – | Y / – |
| `sh S/T` | `sh S-old/S-old/install.sh` | Y / – | Y / – |
| `./build/T` | `./build/O` | – / – | Y / – |
| `source ./build/T` | `source ./build/O` | – / – | Y / – |
| `sh /opt/vendor/T` | `sh /srv/cache/T` | – / – | Y / Y |
| `sh ./build/T` | `sh ./build/S-old/install.sh` | – / – | Y / – |

### Wrappers

`CMD` stands for either extraction above in the first two result columns.
Their negative controls put `tar -tf tool-1.2.3.tar.gz` or
`unzip -l tool-1.2.3.zip` in the same wrapper. Both use `sh T` for
execution. In the last column the extraction is direct and `CMD` stands
for `sh T`, with `sh O` as the negative control. Each cell shows the
chain of interest / negative control. The last three rows are benign
text/operand controls even when they contain the matching spelling.

| Form | Current extraction | Token candidate, extraction | Current execution |
|---|---|---|---|
| `CMD` | Y / – | Y / – | Y / – |
| `xargs CMD` | – / – | Y / – | Y / – |
| `xargs -I{} CMD {}` | – / – | Y / – | Y / – |
| `time CMD` | – / – | Y / – | Y / – |
| `sudo xargs CMD` | – / – | Y / – | Y / – |
| `sh -c "CMD"` | – / – | Y / – | – / – |
| `bash -c 'CMD'` | – / – | Y / – | – / – |
| `echo $(CMD)` | – / – | – / – | Y / – |
| `` echo `CMD` `` (backticks) | – / – | – / – | – / – |
| `(CMD)` | – / – | – / – | Y / – |
| `sh -c '(CMD)'` | – / – | – / – | Y / – |
| `env CMD` | – / – | Y / – | Y / – |
| `nice CMD` | – / – | Y / – | Y / – |
| `sudo CMD` | Y / – | Y / – | Y / – |
| `echo CMD` | – / – | Y / – | Y / – |
| `printf '%s\n' 'CMD'` | – / – | Y / – | – / – |
| `printf '%s\n' 'example; CMD example'` | Y / – | Y / – | Y / – |

A narrower probe adds only literal `time` and `xargs` followed by horizontal
whitespace at the current extraction command position. For both tar and
unzip, each direct wrapper with an extract operand went from **–** to
**Y**. A preceding `echo` and a wrapped listing each stayed **–**. This is
a measured separation of these lexical controls. It inherits the
current separator rule, whose quoted-semicolon limitation is visible above.

### Additional controls

The broad column applies both study-only changes together. The unwrapped
list-only controls also appear in the wrapper table.

| Extraction-side bytes | Execution-side bytes | Current | Broad probes |
|---|---|---|---|
| `printf '%s\n' tool-1.2.3.tar.gz` | `sh T` | – | – |
| `tar -cf tool-1.2.3.tar.gz` | `sh T` | – | – |
| `echo tool.tar -xf tool-1.2.3.tar.gz` | `sh T` | – | Y |
| Extract `other-1.0.tar.gz` or `other-1.0.zip` | `sh T` | – | – |
| Extract `tool-1.2.3.tar.gz` | `sh /opt/vendor/install.sh` | – | – |
| Extract with `-C /opt/vendor` (tar) or `-d /opt/vendor` (unzip) | `sh /opt/vendor/T` | Y | Y |
| Same explicit destination | `sh /opt/other/T` | – | – |

### Byte identity

For each archive format the identity test uses the same source bytes in
both scenarios. Here is the tar input, with a trailing newline on each line.

```sh
tar -xzf tool-1.2.3.tar.gz
sh /opt/vendor/tool-1.2.3/install.sh
```

In one scenario the extraction runs with `/opt/vendor` as its working
directory, and the script comes from the archive. In the other the
extraction happens elsewhere, and the command runs a previously installed
script at the stated path. The same joined bytes and the same split bytes
produce **–** today and **Y** with the prefix candidate, including with
identical scan filenames and order within each layout. The working directory
and script provenance are external to the observed bytes.

## 3. Candidates and verdict

- **Root position and path components.** A full-component match separates
  the prefixed chain from a different archive tree, a stem substring and a
  same-name script without the stem. The unrelated full-stem neighbour and
  the identity case defeat provenance inference. Repetition already fires
  when the first component is the stem. An explicit destination supplies
  enough literal information for the measured existing control.
- **Extraction options and command position.** The current parser separates
  extract from list/create for the tested inputs. In the token probe a plain
  filename stays silent, while the filename with option-shaped operands
  becomes a false candidate. Echo operands and quoted text also fire in
  that probe. Closing punctuation in substitutions and subshells remains
  part of the archive token in those probes, so the broad pattern still
  misses those cases.
- **Wrapper and side.** Literal `time` and `xargs` show separation from the
  measured echo and list controls with the bounded probe. This is evidence
  about command shape, and the probe says nothing about whether `xargs`
  receives input or whether a wrapped installer is malicious. Shell command
  strings and subshells require lexical context. Execution already finds
  shell-shaped operands, including `echo sh …`, so extraction parity by
  widening execution would inherit the same operand problem.

**Verdict.** Keep the matcher and both correlations as shipped. Reject
unrestricted prefix and token matching. Queue a gated review of bounded
extraction wrappers because the narrower lexical separation would change
both archive paths.

### Adoption gate for bounded extraction wrappers

Start with the directly measured `time` and plain `xargs` forms. Specify
operand boundaries and shell lexical context before extending to options
or nested commands. Keep root derivation and option semantics shared across
G41 and G43. Require agreement on the same executable and benign controls
in both sites, with same-file ordering and split-file suppression tested
independently. Pin quoted text, quoted separators, filenames, list/create
modes, malformed inputs and bounded time/size. Re-measure all shipped
corpora v1–v20 with exactly the documented mismatch sets and every
documented detection retained. Review real benign installer evidence
before adoption. Root provenance, archive contents and runtime behavior
remain outside this source-only proposal.

The shipped matcher was re-run over v1–v20. Exact mismatch ID prefixes were
v1 none, v2–v4 n11, v5 n11/n25, v6 n11/n29, v7 n29/n35, v8 n35/n40,
v9 n40, v10–v11 none, v12–v16 n64, v17 n64 plus n87–n96, v18–v19 n87–n96,
and v20 n87–n96 plus n127–n129 and p115–p116. This run measures the shipped
behavior and the synthetic probes. It does not qualify a proposed production
implementation against the adoption gate.

## 4. Research grounding

- AIR disclosed TrojanPony on 26 Nov 2026. One malicious skills.sh listing
  passed three independent audits focused on the skill instructions while
  the payload was in a binary. Coverage on 1 Dec and StepSecurity's 2 Dec
  fork analysis followed the disclosure. A bundled archive is an analogous
  extra layer for installer review: extraction followed by execution can
  happen without a download, and a source heuristic sees only the
  command text. [AIR](https://www.air.security/blog-posts/trojanpony) · [1 Dec coverage](https://dailysecurityreview.com/cyber-security/trojanpony-poisons-ai-coding-agent-skills-across-487-repositories/) · [StepSecurity, 2 Dec](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis)
- GitHub's 2 Dec node-tar advisory batch (CVE-2026-140234–CVE-2026-140245)
  includes path containment and parser interpretation issues. The
  maintainer also documented an entry-visibility differential on 30 Nov.
  An inferred script prefix cannot establish which paths a particular
  extractor will materialize or which entries a different reader will see.
  [Maintainer advisories](https://github.com/isaacs/node-tar/security/advisories) · [Path containment advisory](https://github.com/isaacs/node-tar/security/advisories/GHSA-mhqm-9wj8-w7r4) · [Entry-visibility advisory](https://github.com/isaacs/node-tar/security/advisories/GHSA-5mp5-f8vr-fwgg)
- Knostic's 20 Nov disclosure of `@guicai777/mcp-doctor`, covered again on
  1 Dec, documented an apparent MCP diagnostic launching a bundled
  executable. Salt Labs' 1 Dec MCP OAuth account-takeover research concerns
  authorization, outside this archive matcher. [Knostic](https://www.knostic.ai/blog/an-mcp-config-doctor-that-drops-an-infostealer) · [1 Dec coverage](https://cc.bruniaux.com/security/threats/) · [Salt Labs](https://salt.security/blog/registered-is-not-trusted-one-click-account-takeovers-through-mcp-oauth)
