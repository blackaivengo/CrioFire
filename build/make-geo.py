#!/usr/bin/env python3
"""Makes the data behind the app's Map page (src/CrioFire.Core/Geo): which country an address is
in, and the outlines of the countries.

  npm pack @ip-location-db/dbip-country world-atlas      (and unpack both)
  python build/make-geo.py <dbip-country/package> <world-atlas/package>      needs: pip install pycountry

Addresses: "IP to Country Lite" by DB-IP (https://db-ip.com), CC BY 4.0: the app names it on the
page. Outlines: Natural Earth (public domain) as packed by world-atlas. See THIRD-PARTY-NOTICES.md.
Run it again now and then before a release: addresses move between countries.
"""
import csv
import json
import math
import pathlib
import re
import struct
import sys

import pycountry

OUT = pathlib.Path(__file__).resolve().parent.parent / 'src' / 'CrioFire.Core' / 'Geo'

# Places the outlines have no usable shape for: (latitude, longitude).
PLACES = {'GF': (4.0, -53.1), 'GP': (16.2, -61.5), 'MQ': (14.65, -61.0), 'RE': (-21.1, 55.5), 'YT': (-12.8, 45.15), 'BQ': (12.2, -68.3),
          'BV': (-54.4, 3.4), 'CC': (-12.2, 96.8), 'CX': (-10.5, 105.6), 'SJ': (78.0, 16.0), 'TK': (-9.2, -171.8), 'GI': (36.14, -5.35),
          'UM': (19.3, 166.6), 'TV': (-8.5, 179.2), 'AQ': (-80.0, 0.0), 'US': (39.5, -98.5), 'NO': (61.5, 9.0), 'CA': (57.0, -106.0),
          'RU': (60.0, 95.0), 'FR': (46.6, 2.5), 'NZ': (-41.5, 173.0), 'MY': (4.0, 102.2), 'ID': (-2.5, 118.0), 'FJ': (-17.8, 178.0), 'KI': (1.4, 173.0), 'MA': (31.8, -6.5)}
BY_NAME = {'Kosovo': 'XK', 'N. Cyprus': 'CY', 'Somaliland': 'SO', 'Indian Ocean Ter.': None, 'Siachen Glacier': None}
SHORT = {'XK': 'Kosovo', 'RU': 'Russia', 'IR': 'Iran', 'KR': 'South Korea', 'KP': 'North Korea', 'TW': 'Taiwan', 'VN': 'Vietnam', 'SY': 'Syria', 'LA': 'Laos',
         'MD': 'Moldova', 'TZ': 'Tanzania', 'VE': 'Venezuela', 'BO': 'Bolivia', 'CD': 'Congo (DRC)', 'CG': 'Congo', 'BN': 'Brunei', 'PS': 'Palestine',
         'FM': 'Micronesia', 'VG': 'British Virgin Islands', 'VI': 'U.S. Virgin Islands', 'FK': 'Falkland Islands', 'SX': 'Sint Maarten', 'MF': 'Saint Martin',
         'BQ': 'Caribbean Netherlands', 'SH': 'Saint Helena', 'VA': 'Vatican City', 'MO': 'Macao', 'TR': 'Türkiye'}


def addresses(folder):
    numbers = {}
    tables = []
    for v in (4, 6):
        starts, codes = [], bytearray()

        def add(start, code):
            if codes and codes[-1] == code:
                return
            if starts and starts[-1] == start:   # finer than a /64: the later one
                codes[-1] = code
                return
            starts.append(start)
            codes.append(code)

        end = -1
        shift = 0 if v == 4 else 64
        with open(folder / f'dbip-country-ipv{v}-num.csv', newline='') as f:
            for first, last, code in csv.reader(f):
                first, last = int(first) >> shift, int(last) >> shift
                if first > end + 1 or end < 0:
                    add(0 if end < 0 else end + 1, 0)
                if end < 0 and first == 0:
                    starts.clear(), codes.clear()
                add(first, numbers.setdefault(code, len(numbers) + 1))
                end = last
        if end + 1 < 1 << (32 if v == 4 else 64):
            add(end + 1, 0)
        assert starts[0] == 0 and starts == sorted(set(starts)), v
        tables.append((starts, bytes(codes)))
    assert len(numbers) < 255
    version = json.loads((folder / 'package.json').read_text())['version']
    date = int(re.search(r'\.(\d{8})', version)[1])
    data = bytearray(b'CFGEO1\0\0') + struct.pack('<IIII', date, len(numbers), len(tables[0][0]), len(tables[1][0]))
    data += b''.join(c.encode('ascii') for c in numbers)
    data += struct.pack(f'<{len(tables[0][0])}I', *tables[0][0]) + tables[0][1]
    data += struct.pack(f'<{len(tables[1][0])}Q', *tables[1][0]) + tables[1][1]
    (OUT / 'addresses.bin').write_bytes(data)
    print(f'addresses.bin: {len(data):,} bytes, {len(tables[0][0]):,} + {len(tables[1][0]):,} ranges, {date}')
    return set(numbers)


def decode(topology):
    """TopoJSON arcs, as [longitude, latitude] in degrees."""
    (sx, sy), (tx, ty) = topology['transform']['scale'], topology['transform']['translate']
    arcs = []
    for arc in topology['arcs']:
        x = y = 0
        points = []
        for dx, dy in arc:
            x, y = x + dx, y + dy
            points.append((x * sx + tx, y * sy + ty))
        arcs.append(points)
    return arcs


def rings(geometry, arcs):
    polygons = [geometry['arcs']] if geometry['type'] == 'Polygon' else geometry['arcs'] if geometry['type'] == 'MultiPolygon' else []
    for polygon in polygons:
        for n, ring in enumerate(polygon):
            points = []
            for a in ring:
                part = arcs[a] if a >= 0 else arcs[~a][::-1]
                points += part[1:] if points else part
            yield n == 0, points[:-1] if points[0] == points[-1] else points


def vector(lon, lat):
    lon, lat = math.radians(lon), math.radians(lat)
    return math.cos(lat) * math.sin(lon), math.sin(lat), math.cos(lat) * math.cos(lon)


def area(ring):
    """Twice the signed area on the sphere (small rings): positive when it runs counter-clockwise."""
    total = 0
    for (lon1, lat1), (lon2, lat2) in zip(ring, ring[1:] + ring[:1]):
        d = (lon2 - lon1 + 540) % 360 - 180
        total += math.radians(d) * (2 + math.sin(math.radians(lat1)) + math.sin(math.radians(lat2)))
    turn = sum((b[0] - a[0] + 540) % 360 - 180 for a, b in zip(ring, ring[1:] + ring[:1]))
    if abs(turn) > 180:   # around the south pole, which is on the left going west
        return 1 if turn < 0 else -1
    return -total


def dense(ring):
    """No step longer than 4 degrees, so a border along a parallel stays on it."""
    result = []
    for (lon1, lat1), (lon2, lat2) in zip(ring, ring[1:] + ring[:1]):
        d = (lon2 - lon1 + 540) % 360 - 180
        steps = max(1, math.ceil(max(abs(d) * math.cos(math.radians((lat1 + lat2) / 2)), abs(lat2 - lat1)) / 4))
        for i in range(steps):
            lon = lon1 + d * i / steps
            result.append(((lon + 540) % 360 - 180, lat1 + (lat2 - lat1) * i / steps))
    return result


def middle(ring):
    v = [0.0, 0.0, 0.0]
    vs = [vector(*p) for p in ring]
    for a, b in zip(vs, vs[1:] + vs[:1]):   # weighted by the length of each side
        w = math.dist(a, b)
        for i in range(3):
            v[i] += (a[i] + b[i]) * w
    return math.degrees(math.atan2(v[1], math.hypot(v[0], v[2]))), math.degrees(math.atan2(v[0], v[2]))


def code_of(geometry):
    if number := geometry.get('id'):
        found = pycountry.countries.get(numeric=number)
        return found.alpha_2 if found else None
    return BY_NAME.get(geometry['properties']['name'])


def countries(folder, used):
    coarse = json.loads((folder / 'countries-110m.json').read_text())
    fine = json.loads((folder / 'countries-50m.json').read_text())
    shapes, places = {}, dict(PLACES)
    arcs = decode(coarse)
    for g in coarse['objects']['countries']['geometries']:
        code = code_of(g)
        for _, ring in rings(g, arcs):
            ring = dense(ring)
            shapes.setdefault(code or '??', []).append(ring if area(ring) > 0 else ring[::-1])
    arcs = decode(fine)
    for g in fine['objects']['countries']['geometries']:
        code = code_of(g)
        if code and code not in places and g['properties']['name'] not in BY_NAME or code == 'XK':
            outer = [r for is_outer, r in rings(g, arcs) if is_outer]
            if outer:
                places[code] = middle(max(outer, key=lambda r: abs(area(r))))
    missing = sorted(used - set(places))
    assert not missing, missing
    data = bytearray(b'CFMAP1\0\0') + struct.pack('<H', len(set(places) | set(shapes)))
    for code in sorted(set(places) | set(shapes)):
        found = pycountry.countries.get(alpha_2=code)
        name = (SHORT.get(code) or getattr(found, 'common_name', None) or (found.name if found else '')).split(',')[0].encode()
        lat, lon = places.get(code, (0, 0))
        data += code.encode() + struct.pack('<B', len(name)) + name + struct.pack('<ffH', lat, lon, len(shapes.get(code, [])))
        for ring in shapes.get(code, []):
            data += struct.pack('<H', len(ring))
            for lon, lat in ring:
                data += struct.pack('<hh', round(lon / 180 * 32767), round(lat / 90 * 32767))
    (OUT / 'countries.bin').write_bytes(data)
    print(f'countries.bin: {len(data):,} bytes, {len(places)} places, {sum(len(r) for s in shapes.values() for r in s):,} points')


if __name__ == '__main__':
    OUT.mkdir(exist_ok=True)
    countries(pathlib.Path(sys.argv[2]), addresses(pathlib.Path(sys.argv[1])))
