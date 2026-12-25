# Built-in round-trip bands

ConnGuard compares a visitor's round trip with a band for the country of the
address. A band describes trips **to one server**, so it is only right for the
host it was measured from. The three built-in tables are examples; for your own
host, [calibrate a profile](../connguard/deploy/GEO_RTT.md) and use
`SERVER_LOCATION=custom`.

| `SERVER_LOCATION` | Bands |
| --- | --- |
| `mumbai` (also when unset) | Mumbai, IN |
| `kuala-lumpur`, `kl` | Kuala Lumpur, MY |
| `frankfurt`, `fra` | Frankfurt, DE |
| `custom` | your profile, `geoip/rtt-profile.json` |
| `off` | no comparison with geography |

Case, spaces, `-` and `_` do not matter. Any other value stops the start:
another host's table misjudges every round trip. The start also warns when GeoIP
places the host in another country than the table's.

The source of truth is `connguard/src/geo_rtt.rs`; this page explains it.

## How a band is used

`floor` and `ceiling` are the ends of the band, `mean` its centre.

- **Too high:** `0.95 × tcp_rtt > ceiling`. The 5% is the measurement's own
  tolerance.
- **Too fast:** `1.05 × rtt + slack < floor`, with a slack of 10 ms, or 20 ms for
  floors over 100 ms: a proxy or VPN exit near the server.
- **WebSocket round trip too high:** at least five samples and
  `0.95 × (app_rtt - server_lag) > max(ceiling + 40 ms, 120 ms)`. It does not
  count when the connection's setup shows that the excess came later, from the
  browser.
- The page opens three WebSocket connections with six timed rounds each. The
  result is the median of the three, so one slow connection does not decide.
- One slow route seen by both TCP and WebSocket counts once.
- Over HTTP/3 the TCP round trip of the page's WebSocket connections is compared
  with the same band.

## How the bands were sized

Only each probe's average round trip is used. Worst and last values, timeouts,
probes with material packet loss and isolated spikes are left out.

```text
center = 20% trimmed mean of the probes' averages
        (median when fewer than five usable probes exist)

robust_sigma = 1.4826 × median(|x - median(x)|)

gap = ceil(max(
    15 ms,
    3 × robust_sigma,
    P90 - center,
    0.15 × center
))
```

**Mumbai** has symmetric bands: floor `mean - gap`, ceiling `mean + gap`, rounded
to 1 or 5 ms. Countries with several stable routes (`CN`, `TW`, `PK`, `AU`, `RU`,
`KE`, `ZA`) have a gap wide enough for the central ones.

**Kuala Lumpur and Frankfurt** have a floor and a ceiling sized apart:

- Floor: the fastest sample less max(15 ms, 20%), no higher than 1.5 × light in
  fiber from the country's nearest anchor city, rounded down to 5 ms. At run time
  no floor is lower than light in fiber less 1,000 km of reach.
- Ceiling: the largest of the centre plus Mumbai's gap; the centre plus
  max(15 ms, 15%); the centre plus a last-mile allowance (50 ms for Kuala Lumpur,
  70 ms for Frankfurt); the slowest probe that is not an outlier (past median +
  max(3σ, 15 ms)); and the slowest residential or mobile line, which is never an
  outlier. Rounded up to 5 ms.
- Frankfurt: a country spanning more than 25 ms of light (`RU`, `US`) has no
  outliers, because its slow probes are its far regions.

**Countries without a row** take the band of the nearest measured country,
widened on both sides:

```text
estimated_mean = anchor_mean
estimated_gap  = anchor_gap + max(15 ms, anchor_mean × 0.10)
```

All ISO 3166-1 alpha-2 codes and `XK` are covered. Unknown codes such as `ZZ` are
not compared.

## Mumbai

`CC:mean±gap`, milliseconds.

```text
IN:20±25;BD:47±15;LK:65±30;NP:45±20;PK:235±110;KZ:220±40;UZ:225±40;KG:235±40;TJ:235±40;TM:230±40
AE:105±25;OM:125±20;SA:160±45;QA:145±30;BH:140±25;KW:145±30;IR:210±35;IL:190±25;TR:170±30;CY:200±45;AZ:210±25;GE:205±35;AM:180±30;JO:195±35;LB:220±55;IQ:225±45
SG:60±18;MY:70±20;TH:85±20;ID:80±35;VN:108±25;PH:115±30;HK:98±30;TW:185±100;CN:245±115;JP:128±22;KR:155±45;MN:190±25;LA:91±20;KH:75±25;MM:155±70
AU:200±105;NZ:235±65
DE:135±35;NL:132±25;FR:125±25;GB:140±30;IE:145±25;BE:155±25;LU:165±25;CH:145±35;AT:135±25;IT:150±40;ES:140±35;PT:155±35;NO:165±35;SE:155±40;FI:160±30;DK:175±30;IS:190±45
PL:160±40;CZ:140±30;SK:145±30;HU:145±30;SI:155±30;HR:180±35;RS:165±35;BA:190±35;XK:150±20;RO:155±35;BG:165±30;GR:180±35;UA:160±30;MD:165±30;BY:180±40;LT:160±30;LV:175±30;EE:180±30;RU:185±90;MK:160±30;AL:190±35;ME:180±35
MA:130±25;DZ:175±35;TN:145±30;EG:195±45;GH:255±35;NG:240±25;KE:270±155;ZA:270±150;BJ:252±25;BF:253±25;CG:292±30;SL:264±30;UG:268±30;AO:246±30;RE:225±30;SC:306±35;NA:326±40
US:245±65;CA:225±50;MX:285±35;PR:316±30;CR:305±40;PA:325±40
CO:310±35;BR:295±75;CL:340±45;AR:370±50;PY:255±25;PE:325±35;UY:390±35;EC:330±35;BO:375±35
```

## Kuala Lumpur

`CC:floor-ceiling`, milliseconds.

```text
IN:30-105;BD:35-110;LK:25-100;NP:45-255;PK:60-235;KZ:75-290;UZ:80-295;KG:75-320;TJ:75-320
AE:75-155;OM:65-210;SA:95-260;QA:85-210;BH:90-215;KW:95-285;IR:80-445;IL:110-250;TR:105-250;CY:115-245;AZ:95-290;GE:105-365;AM:105-505;JO:110-360;LB:110-330;IQ:100-290
SG:1-65;MY:1-60;TH:15-95;ID:1-85;VN:15-100;PH:20-95;HK:20-90;TW:45-185;CN:35-355;JP:55-150;KR:65-145;MN:75-185;LA:20-100;KH:10-105;MM:15-105
AU:50-275;NZ:130-280
DE:125-220;NL:130-215;FR:130-295;GB:130-220;IE:135-230;BE:130-285;LU:120-215;CH:125-230;AT:135-240;IT:125-220;ES:125-230;PT:130-220;NO:140-230;SE:140-265;FI:130-290;DK:140-235;IS:155-250
PL:135-230;CZ:135-245;SK:135-225;HU:135-255;SI:140-265;HR:135-235;RS:135-250;BA:135-245;XK:145-235;RO:125-240;BG:130-240;GR:130-255;UA:120-245;MD:125-245;BY:130-255;LT:130-235;LV:130-240;EE:130-275;RU:80-290;MK:130-270;AL:135-255;ME:135-275
MA:135-400;DZ:155-345;TN:130-270;EG:115-275;GH:165-310;NG:150-360;KE:105-390;ZA:125-495;BJ:160-315;BF:170-315;CG:140-390;SL:190-365;UG:115-375;AO:145-355;RE:85-195;SC:75-285;NA:140-405
US:135-330;CA:165-300;MX:190-320;PR:205-350;CR:220-390;PA:245-360
CO:240-360;BR:220-435;CL:215-415;AR:210-445;PY:245-420;PE:255-375;UY:230-350;EC:250-415;BO:270-400
AF:70-445;AS:145-475;BT:40-170;CU:255-510;CV:190-410;DM:255-445;FK:210-725;GW:190-485;IO:50-365;LC:255-420;MW:110-605;PS:110-340;SB:95-435;SN:185-370;SX:220-395
```

## Frankfurt

`CC:floor-ceiling`, milliseconds. `JO`, `ME` and `RE` are estimated from their
nearest measured neighbours.

```text
IN:90-220;BD:110-250;LK:110-210;NP:100-250;PK:85-250;KZ:40-155;UZ:65-150;KG:60-165;TJ:70-170;AE:70-195;OM:75-195;SA:45-145;QA:65-160;BH:65-175;KW:60-150;IR:55-155;IL:40-135;TR:20-110;CY:35-130;AZ:50-150;GE:40-135;AM:40-135;JO:25-150;LB:40-140;IQ:50-145;SG:120-230;MY:120-235;TH:130-255;ID:130-270;VN:130-285;PH:145-255;HK:135-260;TW:140-325;CN:85-330;JP:140-315;KR:125-320;MN:85-180;LA:130-255;KH:140-280;MM:125-330;AU:200-405;NZ:220-355;DE:1-75;NL:1-80;FR:1-80;GB:1-90;IE:5-95;BE:1-90;LU:1-80;CH:1-80;AT:1-85;IT:1-85;ES:5-100;PT:25-115;NO:5-95;SE:1-95;FI:5-95;DK:5-95;IS:25-115;PL:1-90;CZ:1-85;SK:1-85;HU:1-90;SI:1-85;HR:5-90;RS:5-95;BA:5-95;XK:10-100;RO:4-100;BG:5-95;GR:15-110;UA:10-100;MD:15-105;BY:5-100;LT:10-100;LV:10-100;EE:10-100;RU:10-155;MK:10-100;AL:15-105;ME:1-110;MA:20-110;DZ:20-130;TN:20-105;EG:40-165;GH:75-180;NG:60-190;KE:90-305;ZA:130-325;BJ:70-180;BF:60-195;CG:90-215;SL:75-200;UG:85-260;AO:95-210;RE:81-200;SC:90-185;NA:120-220;US:60-190;CA:65-175;MX:110-215;PR:95-200;CR:115-230;PA:125-230;CO:115-220;BR:85-270;CL:160-285;AR:160-300;PY:135-265;PE:145-255;UY:130-235;EC:135-255;BO:155-275
```

## Data sources

| Server | Measurements |
| --- | --- |
| Mumbai | ping and MTR runs, [Globalping](https://globalping.io) probes on five continents |
| Kuala Lumpur | Globalping probes, residential and mobile lines |
| Frankfurt | Globalping and other public ping services |

The country of an address comes from the GeoIP database you install: DB-IP Lite
(CC BY 4.0, [IP Geolocation by DB-IP](https://db-ip.com)) or MaxMind GeoLite2.

## Known limits

- Another provider or site in the same city can need other bands.
- Kuala Lumpur: one to five probes for most countries. Routes without a probe can
  read out of band. One slow line widens a country's ceiling (`AM` 505, `NP` 255,
  `FK` 725).
- Frankfurt: no residential or mobile lines. The ceilings of near countries
  (`DE` 75, `CZ` 85) are the last-mile allowance.
- `TM` is measured only for Mumbai; elsewhere it is estimated from `UZ`.
- GeoIP databases place some addresses in the wrong country, above all for
  roaming SIMs, overseas territories and VPN ranges.
