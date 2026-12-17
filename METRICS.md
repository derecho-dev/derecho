# OSS dashboard vocabulary

Update this dictionary and the dashboard regression tests together when a displayed measure changes. These are interface labels. Keep existing query parameters and wire values stable.

## Availability

| Display | Use |
|---|---|
| 0 | An observed source returned zero occurrences. A zero change reads “No change” or is omitted. |
| — | The source, denominator or comparison is unavailable. Don't infer an installation failure from a quiet period. |
| Insufficient data | Fewer than 10 visits for bounce rate or average duration. |
| Details expired | The period extends beyond retained events. Preserve available rollups, mark partial lists and suppress incomplete session KPIs. |

Use the state as a sub-label beneath a dash in narrow cards. Never substitute zero for missing data. Site source labels describe the last 30 days. For current Sites counts, a recently observed but quiet source can show zero. Historical windows use their own evidence. Report values describe the selected period. Fleet health describes current conditions.

## Traffic and conversions

| Label | Count or denominator |
|---|---|
| Pageviews | Browser-confirmed page loads, including AI referrals. Excludes custom events. Unit “views”. |
| Hybrid | Browser script + server logs. A matched pageview counts once. Log match rate is Hybrid divided by browser-confirmed pageviews and requires both sources. |
| Visitors | Distinct visitor IDs per site per UTC day. Sites adds per-site counts. IDs do not identify people across sites or days. |
| Visits | Sessions starting in the period, split after 30 minutes of inactivity. Views per visit uses those visits. |
| Avg. duration | Average time between the first and last pageview. Single-page visits count as zero seconds. Requires at least 10 visits. Custom events do not extend a visit. |
| Bounce rate | Visits with one pageview divided by visits. Requires at least 10 visits. |
| AI referrals | Pageviews attributed to AI via referrer or campaign source. A subset of pageviews. |
| Other pageviews | Pageviews minus AI referrals. Use alongside AI referrals. |
| Pageviews & AI requests | Combined total adds visible segments once. The full stack sums pageviews and AI requests, excluding Other requests. Reset with “← Combined view”. |
| Previous | The corresponding bucket in the preceding comparable period, using the visible segments. |
| Typical · same weekday | Middle half of up to eight earlier weeks for matching UTC slots. Sum the selected series before ranking. Require records for each selected source and at least four nonzero samples. |
| Other requests | Unverified browser-like requests plus bot requests, including impersonations. Status and path breakdowns use retained responses with their own filters. |
| Page requests | Campaign totals count matching page requests, including unmatched logs on unfiltered reports. Never call these visits. |
| Conversions | Every goal match. Show converting visitors alongside the count. Rate is distinct converting visitor IDs divided by all visitor IDs in scope. |
| Funnels | Ordered steps per visitor ID. Completion and reach use starters. Continued and dropped use the previous step. Page filters do not apply. |

## AI and evidence

AI requests count assistant and crawler requests, including declared requests and excluding impersonations. Crawlers include search. Count requests, never distinct bots, unless explicitly labeled. Use “assistant req”, “crawler req” and “bot req” in compact rows.

| Label | Meaning |
|---|---|
| Signed | Valid signature. Takes precedence over IP matched for the breakdown. |
| IP matched | Address matched a published range. |
| Declared | AI label without conclusive verification, including older records with missing evidence. |
| Impersonated | Excluded from AI requests. Show separately outside the percentage and bar. |
| IP checks | Retained AI-labeled requests with a conclusive range result, including mismatches, over eligible AI-labeled requests. Includes impersonations. |
| Signatures | Recorded signatures across retained traffic, including non-AI bots. Can overlap IP checks. |

## Activity and collection

- **Browser events** count browser and Hybrid rows classified as human, including custom events. **Log & pixel requests** count server and pixel rows. **All events** also includes browser bot rows.
- **Agents** are Derecho collectors only. Use Reporting, Overdue, Offline and Queued. Edge collectors report on traffic and have no heartbeat guarantee.
- **d.js detected** and **d.js not detected** describe a homepage HTML check. Neither establishes current collection. Use **Hybrid**, **Browser** or **Logs only** for observed sources.
- **Event retention** covers raw events and visits. Rollups can last longer. A setting of zero disables pruning.
