# Security policy

ShieldNet is an authenticated, encrypted protocol, so we treat a weakness in
its specification as a security issue. Thank you for reporting one responsibly.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a vulnerability.**
Report it privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Only the
maintainers see the report, and we can discuss it, prepare a revision of the
specification and publish an advisory there before the details become public.

Please include:

- the document and section, for example `spec/transport.md` 12.5, and the
  revision (release tag or commit);
- what an attacker can do, and from where (on the network without the PSK, as
  an admitted peer, as a device answering a client, ...);
- the exchange, datagrams in hex, or the reasoning that shows it;
- the impact as you understand it, and any change to the text you suggest.

We aim to acknowledge a report within a few working days, to keep you informed
while we investigate, and to credit you in the advisory unless you prefer
otherwise. Please give us a reasonable time to publish a revision, and the
implementations a fix, before disclosing the issue publicly.

## Scope

In scope: the protocol as this repository specifies it, in particular

- the transport (`spec/transport.md`): provisioning and the key schedule,
  admission, the authenticated envelope, replay protection, the session
  lifecycle and its bounds;
- the message layer (`spec/message-layer.md`): sealing, the message counter,
  compression and padding;
- the ShieldLED Device Protocol (`spec/application.md`): payload layouts and
  limits, forward compatibility, discovery;
- the test vectors and their generators (`vectors/`), where a vector
  contradicts the text;
- the design notes and the threat model (`design/`), where they claim a
  property the protocol does not have.

Out of scope:

- a defect of an implementation that the specification does not cause: report
  it to that implementation's repository, the same way;
- denial of service by flooding the network beyond what the protocol bounds;
- attacks that need the PSK, or a device's `k_dev` against that same device
  (a `k_dev` that opens any other device is in scope);
- the rendering tools (`tools/`) and the published site, except where they
  misstate the specification.

## Supported versions

| Revision | Supported |
| --- | --- |
| `main` | yes |
| `v1.1.0` | fixes land on `main` and in the next release |

Protocol version 1 is the only version (`spec/transport.md` section 15).
`main` is published on <https://shieldled.github.io/shieldnet-protocol/>, which
is rebuilt from it on every change.
