# Security policy

WaFi sits on the request path in front of other services, so a weakness in it
matters. It is also a young project: version 0.x, with one maintainer. This
page says how to report a problem, which versions get fixes and what you can
expect, without promising more than that.

## Reporting a vulnerability

**Report it privately**, through GitHub:
[Report a vulnerability](https://github.com/huangyingting/wafi/security/advisories/new)
(the repository's *Security* tab). Only you and the maintainer can read the
report.

Do not open a public issue, pull request or discussion about it: the
repository is public, and a description of an unfixed weakness tells others
how to use it.

A useful report says which version or commit, the configuration that matters,
the requests or input that show the problem, and what you expected instead.

## Which versions get security fixes

| Version | Security fixes |
| --- | --- |
| the newest minor line (the `0.x` of the [latest release](https://github.com/huangyingting/wafi/releases/latest)) | yes, as a new release |
| older minor lines | no: upgrade |
| `dev` and the nightly `dev-latest` build | fixed there in the course of development; neither is a supported release |

Before 1.0.0 a new minor version may change configuration or behaviour, and
fixes are not carried back to the older ones. The
[changelog](CHANGELOG.md) says what each release changes.

## What to expect

- The maintainer reads the report, tries to reproduce it and answers in the
  report's thread. This is done on a best-effort basis: there is **no
  guaranteed response or fix time**, and no bug bounty.
- If you have heard nothing after two weeks, open an ordinary issue that only
  asks the maintainer to look at your private report. Put no details in it.
- A confirmed vulnerability is fixed in a new release of the newest line. The
  fix's commits can be visible in this repository shortly before that release
  is published.
- After the release, the advisory is published, with credit to you if you
  want it. Please keep the details private until then.

## What counts

Report privately anything that crashes the gateway or exhausts its CPU or
memory from untrusted input, smuggles requests, gets past authentication or a
tenant boundary, leaks secrets, or lets a realistic attack through a
protection that is set to block. If you are unsure, report privately.

These are not vulnerabilities, and may be ordinary issues:

- a detection rule missing an unusual form of an attack, described without a
  ready-to-use payload;
- a false positive (a harmless request refused);
- a problem that needs the operator's own configuration to be hostile:
  configuration and rule files are trusted.

The [security model](docs/security/model.md) describes the protections and
their limits, and the [findings register](docs/security/findings.md) what has
been found and fixed. How to check that a download is the one the release
workflow built: [releases.md](docs/development/releases.md#what-the-release-workflow-does).
