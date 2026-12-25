# Calibrating Geo-RTT

Geo-RTT compares the round trip to **this verifier** with a band for the place
the visitor's address belongs to. Every verifier that terminates TLS or QUIC
needs its own measurements: another provider, site or route can shift the
distribution. IP geolocation is approximate, above all for mobile networks and
company traffic.

## Before you turn it on

1. Run a test verifier with `SERVER_LOCATION=off`. Collect measurements without
   turning anybody away. Send the tests to the verifier's real TCP and UDP port
   443, and check that ConnGuard measures the visitor's own connection.
2. Choose the groups. For an international service use ISO 3166-1 alpha-2
   country codes. For a local one use the country and first-level region from
   GeoLite2 City, for example `DE-HE`. Compare the code the database returns for
   a test network's address with where that network really is, and count the
   addresses that have no region.
3. Measure real HTTPS connections from several independent operators per group:
   fixed and mobile access, different hours, IPv4 and IPv6, TCP and HTTP/3 where
   available. Keep the round trip, protocol, group, network type and date. Mark
   gaps, leave unknown networks out of the baseline, and keep legitimate VPN and
   company traffic as a separate control group.
4. Check the route from outside. From each test network whose owner agreed, run:

   ```bash
   ping -c 20 verify.example.com
   mtr --tcp --port 443 --report --report-cycles 30 verify.example.com
   ```

   They show route changes and loss. For the thresholds use ConnGuard's own
   round trips: in `GET /me`, `server.rtt_ms` is the value in milliseconds and
   `server.rtt_exact` says whether it belongs to this TCP connection. Compare
   QUIC and WebSocket measurements separately, so that one common band does not
   shut out the honest traffic of one protocol.
5. Start with `min_ms: 0`, which turns off the check for too short a round trip.
   Take `max_ms` from the upper tail of clean measurements plus some room. If the
   99th percentile of a group is 70 ms, a ceiling of 85 ms leaves 15 ms. Test the
   band on other sessions at another time. Compare missing measurements, Geo-RTT
   findings and changed actions for legitimate clients before and after. Leave a
   group without a band when there are too few measurements.
6. Turn on the tested profile and compare again. If false findings rise, go back
   to `SERVER_LOCATION=off` and restart. Keep the measurement date and the
   endpoint's name beside the profile in your own operations repository. The
   `version` in the JSON is the version of its schema.

The rules add tolerances and cross-checks of their own, so `max_ms` alone never
decides about access.

## International service

Copy the [profile by country](rtt-country.example.json) and fill in your values.
The numbers here only show the format.

```json
{
  "version": 1,
  "scope": "country",
  "bands": {
    "DE": { "min_ms": 0, "max_ms": 85 },
    "GB": { "min_ms": 0, "max_ms": 105 },
    "US": { "min_ms": 0, "max_ms": 230 }
  }
}
```

ConnGuard takes the country from `geoip/GeoLite2-Country.mmdb`. Countries without
a row are not compared with geography.

## Local service

Copy the [profile by region](rtt-region.example.json). For a verifier in Germany
you might measure Hesse, Bavaria and North Rhine-Westphalia:

```json
{
  "version": 1,
  "scope": "region",
  "bands": {
    "DE-HE": { "min_ms": 0, "max_ms": 65 },
    "DE-BY": { "min_ms": 0, "max_ms": 95 },
    "DE-NW": { "min_ms": 0, "max_ms": 80 }
  }
}
```

Put a GeoLite2 City database you obtained yourself at
`geoip/GeoLite2-City.mmdb`. Addresses without a first-level region, and regions
without a row, are not compared with geography. The comparisons between TCP and
WebSocket round trips keep working.

## Applying it

Put **one** finished profile at `geoip/rtt-profile.json` in ConnGuard's working
directory; for the [installer](README.md) with the default `PREFIX` that leads to
`/opt/connguard/connguard/geoip/rtt-profile.json`. Check it from that directory
before you install or restart:

```bash
SERVER_LOCATION=custom /path/to/axum-static-https --check-rtt-profile
```

Set `SERVER_LOCATION=custom` in the service's environment. After the restart, the
journal names the chosen profile and the GeoLite database it loaded. Invalid JSON
stops the start with an error; a missing database only skips the comparison. Keep
the profile when you update in place, and make a new one when the verifier moves.
