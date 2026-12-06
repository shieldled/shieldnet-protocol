# Changelog

All notable changes to the **ShieldNet protocol** specifications are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.1] - 2026-12-06

### Changed

- **Discovery service types** (`spec/application.md` section 8): a device announces
  `_sled_<family>._udp`, the family 1 to 10 lowercase letters and digits. A device
  SHOULD answer DNS-SD service type enumeration (RFC 6763 section 9), and a controller
  SHOULD enumerate and browse every `_sled_<family>._udp` type it hears, and still
  browse `_sled_s1._udp` and `_sled_l1._udp` directly, for devices that do not answer.
  Before, the specification named a fixed list of service types.
- A note on why the underscore in `sled_<family>` is kept, although RFC 6335
  section 5.1 does not allow it in a registered service name. RFC 6335 is added to
  the informative references.
- `design/application.md`: the reasoning behind the change.

Nothing changes on the wire: implementations of 1.0.0 interoperate with 1.0.1.

## [1.0.0] - 2026-12-02

First release: the ShieldNet Transport Protocol, the ShieldNet Message Layer and the
ShieldLED Device Protocol, version 1, with their test vectors.

[1.0.1]: https://github.com/shieldled/shieldnet-protocol/releases/tag/v1.0.1
[1.0.0]: https://github.com/shieldled/shieldnet-protocol/releases/tag/v1.0.0
