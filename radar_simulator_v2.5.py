import csv
import json
import math
import random
import socket
import time
import xml.etree.ElementTree as ET

from datetime import datetime, UTC
from geopy.distance import geodesic
from shapely.geometry import (
    Polygon,
    Point
)

# ==========================================================
# CONFIGURATION
# ==========================================================

# KML containing a SINGLE radar point
RADAR_KML_FILE = "radar.kml"
CAMERAS_KML_FILE = "cameras.kml"
PIDS_KML_FILE = "doc.kml"

PIDS_MIN_RANGE_M = 0
PIDS_MAX_RANGE_M = 10

PIDS_DEVICE_TYPE = 11

GENERATE_KML_OUTPUT = True
KML_OUTPUT_FILE = "generated_alerts.kml"

# Coverage Zone (meters)
RADAR_MIN_RANGE_M = 50
RADAR_MAX_RANGE_M = 500

CAMERA_MIN_RANGE_M = 25
CAMERA_MAX_RANGE_M = 150

CAMERA_FOV_DEG = 60

CAMERA_BEARINGS = [
    0,
    360,
    240,
    216,
    108
]
RADAR_DEVICE_TYPE = 9
CAMERA_DEVICE_TYPE = 10

# Number of alerts
NUM_ALERTS = 10

# Priority Thresholds
HIGH_PRIORITY_MAX = 1500
MEDIUM_PRIORITY_MAX = 3500

# Timing between alerts
MIN_DELAY_SEC = 2
MAX_DELAY_SEC = 4

# UDP Settings
UDP_IP = "172.20.148.254"
UDP_PORT = 5005

# Packet Format
# Options:
# "json"
# "spider"
UDP_FORMAT = "spider"

# CSV Output
CSV_OUTPUT_FILE = "generated_alerts.csv"

# ==========================================================
# SPIDER CONFIGURATION
# ==========================================================

DEVICE_ID = 3
DEVICE_HEIGHT = 0
DEVICE_BEARING = 0

FOV_START = 0
FOV_END = 360

DEFAULT_TARGET_TYPE = 0
DEFAULT_CONFIDENCE = 95
DEFAULT_SPEED = 0
DEFAULT_ELEVATION = 0
DEFAULT_HEIGHT = 0

# ==========================================================
# KML PARSER
# ==========================================================


def read_radar_coordinates(kml_file):
    """
    Reads radar coordinates from a KML containing
    a single Point.
    Returns:
        latitude, longitude
    """

    tree = ET.parse(kml_file)
    root = tree.getroot()

    namespace = {
        "kml": "http://www.opengis.net/kml/2.2"
    }

    coord_element = root.find(
        ".//kml:Point/kml:coordinates",
        namespace
    )

    if coord_element is None:
        raise Exception(
            "No Point coordinates found in KML."
        )

    coords = coord_element.text.strip()

    values = coords.split(",")

    if len(values) < 2:
        raise Exception(
            "Invalid coordinate format in KML."
        )

    longitude = float(values[0])
    latitude = float(values[1])

    return latitude, longitude


# ==========================================================
# KML PARSER for camera
# ==========================================================
def read_camera_coordinates(kml_file):

    tree = ET.parse(kml_file)
    root = tree.getroot()

    namespace = {
        "kml": "http://www.opengis.net/kml/2.2"
    }

    cameras = []

    placemarks = root.findall(
        ".//kml:Placemark",
        namespace
    )

    for idx, placemark in enumerate(placemarks):

        point = placemark.find(
            ".//kml:Point/kml:coordinates",
            namespace
        )

        if point is None:
            continue

        name_element = placemark.find(
            "kml:name",
            namespace
        )

        if name_element is not None:
            name = name_element.text
        else:
            name = f"Camera_{idx+1}"

        lon, lat = point.text.strip().split(",")[:2]

        cameras.append(
            (
                name,
                float(lat),
                float(lon)
            )
        )

    return cameras


def read_pids_polygon(kml_file):

    tree = ET.parse(kml_file)
    root = tree.getroot()

    coord_element = root.find(
        ".//{*}Polygon//{*}coordinates"
    )

    if coord_element is None:

        raise Exception(
            "No Polygon coordinates found in PIDS KML."
        )

    polygon_points = []

    coordinates_text = (
        coord_element.text.strip()
    )

    for coord in coordinates_text.split():

        values = coord.split(",")

        if len(values) < 2:
            continue

        lon = float(values[0])
        lat = float(values[1])

        polygon_points.append(
            (
                lon,
                lat
            )
        )

    if len(polygon_points) < 3:

        raise Exception(
            "Invalid polygon in PIDS KML."
        )

    return polygon_points
# ==========================================================
# ALERT GENERATION
# ==========================================================

def generate_uniform_distance(
    min_range,
    max_range
):
    return math.sqrt(
        random.uniform(
            min_range ** 2,
            max_range ** 2
        )
    )


def determine_priority(distance):

    if distance <= HIGH_PRIORITY_MAX:
        return "HIGH"

    if distance <= MEDIUM_PRIORITY_MAX:
        return "MEDIUM"

    return "LOW"


def generate_radar_alert_location(
    radar_lat,
    radar_lon
):
    """
    Generates random point inside
    the coverage annulus.
    """

    bearing = random.uniform(0, 360)

    distance = generate_uniform_distance(
    RADAR_MIN_RANGE_M,
    RADAR_MAX_RANGE_M
    )

    destination = geodesic(
        meters=distance
    ).destination(
        (radar_lat, radar_lon),
        bearing
    )

    return (
        destination.latitude,
        destination.longitude,
        distance,
        bearing
    )

def generate_camera_alert_location(
    camera_lat,
    camera_lon,
    camera_bearing
):

    half_fov = CAMERA_FOV_DEG / 2

    bearing = random.uniform(
        camera_bearing - half_fov,
        camera_bearing + half_fov
    ) % 360

    distance = generate_uniform_distance(
        CAMERA_MIN_RANGE_M,
        CAMERA_MAX_RANGE_M
    )

    destination = geodesic(
        meters=distance
    ).destination(
        (camera_lat, camera_lon),
        bearing
    )

    return (
        destination.latitude,
        destination.longitude,
        distance,
        bearing
    )

def generate_pids_alert_location(
    polygon_points
):

    perimeter_polygon = Polygon(
        polygon_points
    )

    buffer_polygon = perimeter_polygon.buffer(
        0.0001
    )

    alert_zone = buffer_polygon.difference(
        perimeter_polygon
    )

    minx, miny, maxx, maxy = (
        alert_zone.bounds
    )

    while True:

        random_point = Point(
            random.uniform(
                minx,
                maxx
            ),
            random.uniform(
                miny,
                maxy
            )
        )

        if alert_zone.contains(
            random_point
        ):

            return (
                random_point.y,
                random_point.x
            )
# ==========================================================
# PACKET BUILDERS
# ==========================================================

def build_json_packet(alert):

    return json.dumps(alert)


def build_spider_packet(
    alert,
    sensor_lat,
    sensor_lon,
    device_type
):
    """
    SPIDER radar packet format
    """

    event_time = int(time.time())

    packet = [
        DEVICE_ID,
        device_type,
        sensor_lat,
        sensor_lon,
        DEVICE_HEIGHT,
        DEVICE_BEARING,
        FOV_START,
        FOV_END,
        alert["alert_id"],
        alert["latitude"],
        alert["longitude"],
        round(alert["distance_m"], 2),
        round(alert["bearing"], 2),
        DEFAULT_TARGET_TYPE,
        DEFAULT_CONFIDENCE,
        event_time,
        0,
        "",
        DEFAULT_SPEED,
        DEFAULT_ELEVATION,
        DEFAULT_HEIGHT
    ]

    return ",".join(map(str, packet))


# ==========================================================
# UDP
# ==========================================================

udp_socket = socket.socket(
    socket.AF_INET,
    socket.SOCK_DGRAM
)


def send_udp(packet):

    udp_socket.sendto(
        packet.encode("utf-8"),
        (UDP_IP, UDP_PORT)
    )


# ==========================================================
# KML OUTPUT
# ==========================================================
def generate_output_kml(
    radar_lat,
    radar_lon,
    cameras,
    pids_polygon,
    alerts,
    output_file
):

    circle_points_outer = []
    circle_points_inner = []
    perimeter_polygon = Polygon(
        pids_polygon
    )

    buffer_polygon = perimeter_polygon.buffer(
        0.0001
    )    
    perimeter_coords = " ".join(
        [
            f"{lon},{lat},0"
            for lon, lat in pids_polygon
        ]
    )
    buffer_coords = " ".join(
        [
            f"{lon},{lat},0"
            for lon, lat
            in buffer_polygon.exterior.coords
        ]
    )
    for angle in range(361):

        outer_point = geodesic(
            meters=RADAR_MAX_RANGE_M
        ).destination(
            (radar_lat, radar_lon),
            angle
        )

        circle_points_outer.append(
            f"{outer_point.longitude},{outer_point.latitude},0"
        )

        inner_point = geodesic(
            meters=RADAR_MIN_RANGE_M
        ).destination(
            (radar_lat, radar_lon),
            angle
        )

        circle_points_inner.append(
            f"{inner_point.longitude},{inner_point.latitude},0"
        )

    kml_content = f'''<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2">
<Document>

    <name>Radar Simulation Output</name>

    <Style id="radarStyle">
        <IconStyle>
            <color>ff0000ff</color>
            <scale>1.4</scale>
        </IconStyle>
    </Style>
    <Style id="cameraStyle">
        <IconStyle>
         <color>ffff0000</color>
         <scale>1.4</scale>
        </IconStyle>
    </Style>

    <Style id="radarHighStyle">
        <IconStyle>
            <color>ff0000ff</color>
            <scale>1.2</scale>
        </IconStyle>
    </Style>

    <Style id="radarMediumStyle">
        <IconStyle>
            <color>ff00ffff</color>
            <scale>1.2</scale>
        </IconStyle>
    </Style>

    <Style id="radarLowStyle">
        <IconStyle>
            <color>ff00ff00</color>
            <scale>1.2</scale>
        </IconStyle>
    </Style>

    <Style id="cameraHighStyle">
        <IconStyle>
            <color>ffffffff</color>
            <scale>1.2</scale>
        </IconStyle>
    </Style>

    <Style id="cameraMediumStyle">
        <IconStyle>
            <color>ffffffff</color>
            <scale>1.2</scale>
        </IconStyle>
    </Style>

    <Style id="cameraLowStyle">
        <IconStyle>
            <color>ffffffff</color>
            <scale>1.2</scale>
        </IconStyle>
    </Style>
    <Style id="pidsPolygonStyle">
        <LineStyle>
            <color>ff000000</color>
            <width>3</width>
        </LineStyle>
    </Style>

    <Style id="pidsBufferStyle">
        <LineStyle>
            <color>ff0000ff</color>
            <width>3</width>
        </LineStyle>

        <PolyStyle>
            <color>220000ff</color>
        </PolyStyle>
    </Style>

    <Style id="pidsAlertStyle">
        <IconStyle>
            <color>ffffff00</color>
            <scale>1.3</scale>
        </IconStyle>
    </Style>

    <Placemark>
        <name>Radar</name>
        <styleUrl>#radarStyle</styleUrl>
        <Point>
            <coordinates>
                {radar_lon},{radar_lat},0
            </coordinates>
        </Point>
    </Placemark>
    <Placemark>

        <name>PIDS Perimeter</name>

        <styleUrl>#pidsPolygonStyle</styleUrl>

        <Polygon>

            <outerBoundaryIs>

                <LinearRing>

                    <coordinates>

                        {perimeter_coords}

                    </coordinates>

                </LinearRing>

            </outerBoundaryIs>

        </Polygon>

    </Placemark>
    <Placemark>

        <name>PIDS Detection Zone</name>

        <styleUrl>#pidsBufferStyle</styleUrl>

        <Polygon>

            <outerBoundaryIs>

                <LinearRing>

                    <coordinates>

                        {buffer_coords}

                    </coordinates>

                </LinearRing>

            </outerBoundaryIs>

        </Polygon>

    </Placemark>
    <Placemark>
        <name>Coverage Boundary ({RADAR_MAX_RANGE_M}m)</name>
        <LineString>
            <coordinates>
                {" ".join(circle_points_outer)}
            </coordinates>
        </LineString>
    </Placemark>

    <Placemark>
        <name>Exclusion Zone ({RADAR_MIN_RANGE_M}m)</name>
        <LineString>
            <coordinates>
                {" ".join(circle_points_inner)}
            </coordinates>
        </LineString>
    </Placemark>
'''
    for idx, camera in enumerate(cameras[:5]):

        camera_name = camera[0]
        camera_lat = camera[1]
        camera_lon = camera[2]

        center_bearing = CAMERA_BEARINGS[idx]

        half_fov = CAMERA_FOV_DEG / 2

        start_bearing = (
            center_bearing - half_fov
        ) % 360

        end_bearing = (
            center_bearing + half_fov
        ) % 360

        arc_points = []

        angle = start_bearing

        while True:

            point = geodesic(
                meters=CAMERA_MAX_RANGE_M
            ).destination(
                (camera_lat, camera_lon),
                angle
            )

            arc_points.append(
                f"{point.longitude},{point.latitude},0"
            )

            angle = (angle + 2) % 360

            if abs(
                (angle - end_bearing + 360) % 360
            ) < 2:
                break

        polygon_coords = (
            f"{camera_lon},{camera_lat},0 "
            + " ".join(arc_points)
            + f" {camera_lon},{camera_lat},0"
        )

        kml_content += f'''

        <Placemark>

            <name>{camera_name}</name>

            <styleUrl>#cameraStyle</styleUrl>

            <Point>

                <coordinates>
                    {camera_lon},
                    {camera_lat},
                    0
                </coordinates>

            </Point>

        </Placemark>

        <Placemark>

            <name>{camera_name} FOV</name>

            <Style>
                <LineStyle>
                    <color>66ff0000</color>
                    <width>1</width>
                </LineStyle>

                <PolyStyle>
                    <color>2200ff00</color>
                </PolyStyle>
            </Style>

            <Polygon>

                <outerBoundaryIs>

                    <LinearRing>

                        <coordinates>

                            {polygon_coords}

                        </coordinates>

                    </LinearRing>

                </outerBoundaryIs>

            </Polygon>

        </Placemark>
    '''


    for alert in alerts:

        if alert["sensor_type"] == "RADAR":

            if alert["priority"] == "HIGH":
                style = "#radarHighStyle"

            elif alert["priority"] == "MEDIUM":
                style = "#radarMediumStyle"

            else:
                style = "#radarLowStyle"

        elif alert["sensor_type"] == "PIDS":

            style = "#pidsAlertStyle"

        else:

            style = "#cameraHighStyle"

        kml_content += f'''
    <Placemark>
        <name>{alert["sensor_name"]}_{alert["alert_id"]}</name>
        <description>
Priority: {alert["priority"]}
Distance: {alert["distance_m"]}m
Timestamp: {alert["timestamp"]}
        </description>

        <styleUrl>{style}</styleUrl>

        <Point>
            <coordinates>
                {alert["longitude"]},
                {alert["latitude"]},
                0
            </coordinates>
        </Point>
    </Placemark>
'''

    kml_content += """
</Document>
</kml>
"""

    with open(
        output_file,
        "w",
        encoding="utf-8"
    ) as f:
        f.write(kml_content)
# MAIN SIMULATION
# ==========================================================

def run_simulation():

    radar_lat, radar_lon = read_radar_coordinates(
        RADAR_KML_FILE
    )

    cameras = read_camera_coordinates(
        CAMERAS_KML_FILE
    )
    pids_polygon = read_pids_polygon(
    PIDS_KML_FILE
    )

    print("\n===================================")
    print("RADAR ALERT SIMULATOR")
    print("===================================")
    print(f"Radar Lat : {radar_lat}")
    print(f"Radar Lon : {radar_lon}")
    print(f"Format    : {UDP_FORMAT}")
    print("===================================\n")

    csv_alerts = []

    for alert_id in range(
        1,
        NUM_ALERTS + 1
    ):

        (
            alert_lat,
            alert_lon,
            distance,
            bearing
        ) = generate_radar_alert_location(
            radar_lat,
            radar_lon
        )

        priority = determine_priority(
            distance
        )

        timestamp = datetime.now(UTC).isoformat()

        alert = {
            "sensor_type": "RADAR",
            "sensor_name": "RADAR",
            "alert_id": alert_id,
            "priority": priority,
            "latitude": round(alert_lat, 8),
            "longitude": round(alert_lon, 8),
            "distance_m": round(distance, 2),
            "bearing": round(bearing, 2),
            "timestamp": timestamp
        }

        if UDP_FORMAT.lower() == "json":

            packet = build_json_packet(
                alert
            )

        elif UDP_FORMAT.lower() == "spider":

            packet = build_spider_packet(
                alert,
                radar_lat,
                radar_lon,
                RADAR_DEVICE_TYPE
            )

        else:

            raise ValueError(
                f"Unsupported UDP_FORMAT: {UDP_FORMAT}"
            )

        send_udp(packet)

        csv_alerts.append(alert)

        for idx, camera in enumerate(cameras[:5]):

            camera_name = camera[0]
            camera_lat = camera[1]
            camera_lon = camera[2]

            (
                camera_alert_lat,
                camera_alert_lon,
                camera_distance,
                camera_bearing
            ) = generate_camera_alert_location(
                camera_lat,
                camera_lon,
                CAMERA_BEARINGS[idx]
            )

            camera_priority = determine_priority(
                camera_distance
            )

            camera_timestamp = datetime.now(
                UTC
            ).isoformat()

            camera_alert = {

                "sensor_type": "CAMERA",

                "sensor_name": camera_name,

                "alert_id": alert_id,

                "priority": camera_priority,

                "latitude": round(
                    camera_alert_lat,
                    8
                ),

                "longitude": round(
                    camera_alert_lon,
                    8
                ),

                "distance_m": round(
                    camera_distance,
                    2
                ),

                "bearing": round(
                    camera_bearing,
                    2
                ),

                "timestamp": camera_timestamp
            }

            if UDP_FORMAT.lower() == "json":

                camera_packet = build_json_packet(
                    camera_alert
                )

            elif UDP_FORMAT.lower() == "spider":

                camera_packet = build_spider_packet(
                    camera_alert,
                    camera_lat,
                    camera_lon,
                    CAMERA_DEVICE_TYPE
                )

            else:

                raise ValueError(
                    f"Unsupported UDP_FORMAT: "
                    f"{UDP_FORMAT}"
                )

            send_udp(camera_packet)

            csv_alerts.append(
                camera_alert
                )

            print(
                f"[{camera_name}] "
                f"[{alert_id}/{NUM_ALERTS}] "
                f"{camera_priority:<6} "
                f"{camera_distance:8.2f}m "
                f"({camera_alert_lat:.6f}, "
                f"{camera_alert_lon:.6f})"
            )
        
        pids_lat, pids_lon = (
        generate_pids_alert_location(
        pids_polygon
            )
        )
        pids_alert = {

            "sensor_type": "PIDS",

            "sensor_name": "PIDS",

            "alert_id": alert_id,

            "priority": "HIGH",

            "latitude": round(
                pids_lat,
                8
            ),

            "longitude": round(
                pids_lon,
                8
            ),

            "distance_m": 0,

            "bearing": 0,

            "timestamp": datetime.now(
                UTC
            ).isoformat()
        }        
        if UDP_FORMAT.lower() == "json":

            pids_packet = build_json_packet(
                pids_alert
            )

        elif UDP_FORMAT.lower() == "spider":

            pids_packet = build_spider_packet(
                pids_alert,
                pids_lat,
                pids_lon,
                PIDS_DEVICE_TYPE
            )

        else:

            raise ValueError(
                f"Unsupported UDP_FORMAT: "
                f"{UDP_FORMAT}"
            )
        
        send_udp(
            pids_packet
        )

        csv_alerts.append(
            pids_alert
        )

        print(
            f"[PIDS] "
            f"[{alert_id}/{NUM_ALERTS}] "
            f"({pids_lat:.6f}, "
            f"{pids_lon:.6f})"
        )        

        print(
            f"[RADAR] "
            f"[{alert_id}/{NUM_ALERTS}] "
            f"{priority:<6} "
            f"{distance:8.2f}m "
            f"({alert_lat:.6f}, {alert_lon:.6f})"
        )

        if alert_id < NUM_ALERTS:

            delay = random.uniform(
                MIN_DELAY_SEC,
                MAX_DELAY_SEC
            )

            print(
                f"Waiting {delay:.2f} seconds...\n"
            )

            time.sleep(delay)

    # ======================================================
    # CSV EXPORT
    # ======================================================

    with open(
        CSV_OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "sensor_type",
            "sensor_name",
            "alert_id",
            "priority",
            "latitude",
            "longitude",
            "distance_m",
            "bearing",
            "timestamp"
        ])

        for alert in csv_alerts:

            writer.writerow([
                alert["sensor_type"],
                alert["sensor_name"],
                alert["alert_id"],
                alert["priority"],
                alert["latitude"],
                alert["longitude"],
                alert["distance_m"],
                alert["bearing"],
                alert["timestamp"]
            ])

    print("\n===================================")

    if GENERATE_KML_OUTPUT:

        generate_output_kml(
            radar_lat,
            radar_lon,
            cameras,
            pids_polygon,
            csv_alerts,
            KML_OUTPUT_FILE
        )

        print(
            f"KML Saved: {KML_OUTPUT_FILE}"
        )
    print("\n===================================")
    print("SIMULATION COMPLETE")
    print(f"CSV Saved: {CSV_OUTPUT_FILE}")

    if GENERATE_KML_OUTPUT:
        print(f"KML Saved: {KML_OUTPUT_FILE}")

    print("===================================")


if __name__ == "__main__":
    run_simulation()