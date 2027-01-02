# Security policy

## Reporting a vulnerability

GitHub Private Vulnerability Reporting is the private channel for this
repository. Open the repository's **Security** tab and choose **Report a
vulnerability**. Do not open a public issue, pull request or discussion for a
security problem.

The repository owner must enable GitHub Private Vulnerability Reporting in
the repository settings for this channel to be available. If the reporting
button is unavailable, open a minimal public issue asking the owner to provide
a private channel; do not include vulnerability details in that issue.

Reports and follow-up discussion are handled privately with the reporter.
Please allow time for investigation and a coordinated fix and release before
public disclosure.

## Supported versions

Security fixes are provided for the latest `0.2.x` release line. Older
versions and unreleased branches are not supported. If a future release line
is published, this policy will be updated to name the supported line.

## In scope

Security issues in this crate include:

- cryptography, key derivation, encryption, MAC/MetaMac or wire-format
  handling that breaks confidentiality, integrity or compatibility;
- failures to redact secrets in `Debug`, errors, tracing or other output, or
  failures to zeroize owned secret material as documented;
- parsing or handling of untrusted protocol, JSON, base64, link or key input
  that leads to panics, unsafe behavior, resource exhaustion or acceptance of
  invalid data;
- exposure of file keys, session tokens, passwords, MFA codes, decrypted node
  attributes or private links with keys.

## Out of scope

The following are not handled under this policy:

- vulnerabilities in MEGA's service, servers or official applications;
- attacks that require a compromised device, account, browser extension or
  local environment, or social engineering of the user;
- denial of service against MEGA infrastructure;
- vulnerabilities in direct dependencies of this crate that have no
  exploitable impact through this crate; report those to the upstream
  project or through GitHub's dependency advisory channels;
- automated scanner findings that do not demonstrate impact on this crate.

## What to include

Please provide enough detail to reproduce and assess the issue:

- affected version or commit, and the relevant feature or configuration;
- affected component or public API, if known;
- a minimal reproduction using synthetic values, for example a loopback mock
  or a small code snippet;
- the impact and the observed versus expected behavior;
- any suggested fix or mitigation, if you have one.

Do not include real credentials, passwords, MFA codes or secrets, session ids,
private links with keys, decrypted node attributes or user data in a report,
issue, log or test case. Use synthetic values and redact sensitive output
before posting it.
