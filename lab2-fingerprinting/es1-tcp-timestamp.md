# Lab 2 – Ex. 1 · Distinguishing the PCs behind a NAT from their clocks

The office browses through a NAT, so from the outside every computer appears with
the same address, `198.51.100.7`: the source address no longer says anything
about who generated a connection. The problem is to find, starting from the only
`POST /admin/login` present in the capture, all the other connections made by the
same PC, and to recompose a 48-digit token from their `X-Trace` headers.

The technique, described by Kohno et al., exploits a physical fact: every machine
has a slightly different clock. The TCP *timestamp* option carries a counter
(TSval) that grows at a fixed frequency characteristic of the host.
If a PC's TSvals are plotted against real time, they all fall on a straight line;
different PCs, having different frequencies and starting values, lie on different
lines. Recognizing the admin's PC therefore means recognizing its line.

The only `POST /admin/login` fixes a point on that line. By measuring its
connection you obtain the slope — about 1000 ticks per second — and even a small
constant imperfection, an offset of +33 ppm, which is the clock *skew* the whole
of Kohno's idea rests on. At this point it is enough to keep the requests whose
TSval stays close to the anchor's line: what remains are the 22 connections of
the same PC, and their `X-Trace` headers, read in the order of the index *n*,
recompose the token.

The choice of tolerance is part of the lesson. If it is too tight, the skew
pushes the connections furthest in time off the line and you lose pieces; if it
is too loose, you also catch a second PC, whose line is just ~318,000 ticks away
and on a graph in the billions looks the same. The right value sits comfortably
in between.

**Wireshark filters used.** Locating the anchor and selecting its line:

```
http.request.method == "POST"
http.request && abs(double(tcp.options.timestamp.tsval) - 1711358341 - 1000 * {double(frame.time_relative) - 447.288498}) < 1000
```

(the second filter requires Wireshark 4.6; a TSecr-based variant works on 4.2 as
well). The `X-Trace` header is added as a column with *Apply as Column*, setting
*Occurrence = 4*.

**Flag:** `netsec{42ae21685d4956dabf127397577d6edd243b3d8ed6ceca9a}`
