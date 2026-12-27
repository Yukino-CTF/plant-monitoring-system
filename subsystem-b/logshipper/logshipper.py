#!/usr/bin/env python3

"""
Lab 7 - IoT Security Event Logshipper

Modes:
    broker  : Mosquitto security logs
    gateway : Ubuntu SSH, UFW and Fail2ban logs

Transport:
    MQTT over mutual TLS, QoS 1
"""

import os
import re
import ssl
import sys
import json
import time
import socket
import subprocess
import threading
import queue


# ==================================================
# CONFIGURATION
# ==================================================

MODE = os.getenv("MODE", "broker")

HOST = os.getenv("EVENT_HOST", socket.gethostname())

MQTT_HOST = os.getenv("MQTT_HOST", "iot-mosquitto")
MQTT_PORT = int(os.getenv("MQTT_PORT", "8883"))

PKI_DIR = os.getenv("PKI_DIR", "/pki")

CLIENT_ID = os.getenv(
    "MQTT_CLIENT_ID",
    f"logshipper-{MODE}"
)

TOPIC = os.getenv("EVENT_TOPIC", "secmon/mosquitto/events")

BROKER_LOG = os.getenv(
    "BROKER_LOG",
    "/logs/security.log"
)


# ==================================================
# DETECTION PATTERNS
# ==================================================

RULES = [
    (
        "mqtt_tls_fail",
        r"OpenSSL Error|TLS handshake failed"
    ),
    (
        "mqtt_acl_deny",
        r"Denied (?:PUBLISH|SUBSCRIBE) from (?P<id>\S+)"
    ),
    (
        "mqtt_connect",
        r"New client connected from "
        r"(?P<src>[\d.]+):\d+ as (?P<id>\S+)"
    ),
    (
        "ssh_fail",
        r"Failed \S+ for (?:invalid user )?"
        r"(?P<id>\S+) from (?P<src>[\d.]+)"
    ),
    (
        "ssh_invalid_user",
        r"Invalid user (?P<id>\S+) from (?P<src>[\d.]+)"
    ),
    (
        "ssh_login",
        r"Accepted \S+ for (?P<id>\S+) from (?P<src>[\d.]+)"
    ),
    (
        "fw_block",
        r"\[UFW BLOCK\].*SRC=(?P<src>[\d.]+)"
        r".*DPT=(?P<port>\d+)"
    ),
    (
        "f2b_ban",
        r"\bBan (?P<src>[\d.]+)"
    )
]

RULES = [
    (event_type, re.compile(pattern, re.IGNORECASE))
    for event_type, pattern in RULES
]


# ==================================================
# EVENT NORMALIZATION
# ==================================================

def normalize(line):

    for event_type, pattern in RULES:

        match = pattern.search(line)

        if not match:
            continue

        event = {
            "ts": time.time(),
            "host": HOST,
            "type": event_type,
            **match.groupdict(),
            "raw": line.strip()[:300]
        }

        return event

    return None


# ==================================================
# LOG SOURCES
# ==================================================

def get_sources():

    if MODE == "broker":

        return [
            ["tail", "-n", "0", "-F", BROKER_LOG]
        ]

    if MODE == "gateway":

        return [
            [
                "journalctl",
                "-u", "ssh",
                "-f", "-n", "0",
                "-o", "cat"
            ],
            [
                "journalctl",
                "-k",
                "-f", "-n", "0",
                "-o", "cat"
            ],
            [
                "tail", "-n", "0", "-F",
                "/var/log/fail2ban.log"
            ]
        ]

    raise ValueError(f"Unsupported MODE: {MODE}")


# ==================================================
# LOG COLLECTION
# ==================================================

events = queue.Queue(maxsize=1000)


def follow(command):

    while True:

        print(
            f"[SOURCE] {' '.join(command)}",
            flush=True
        )

        try:

            proc = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                text=True,
                errors="replace",
                bufsize=1
            )

            for line in proc.stdout:

                event = normalize(line)

                if event is None:
                    continue

                # Prevent recursive ACL-denial forwarding
                # if the collection agent itself is denied.
                if (
                    event["type"] == "mqtt_acl_deny"
                    and str(event.get("id", "")).startswith(
                        "logshipper-"
                    )
                ):
                    print(
                        "[ERROR] Logshipper ACL denial",
                        flush=True
                    )
                    continue

                events.put(event)

            proc.wait()

        except OSError as exc:

            print(f"[SOURCE ERROR] {exc}", flush=True)

        time.sleep(3)


# ==================================================
# MQTT CLIENT
# ==================================================

def main():

    import paho.mqtt.client as mqtt

    connected = threading.Event()

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=CLIENT_ID
    )

    def on_connect(
        client, userdata, flags, reason_code, properties
    ):

        if reason_code == 0:

            connected.set()

            print(
                f"[CONNECTED] {MQTT_HOST}:{MQTT_PORT}",
                flush=True
            )

        else:

            connected.clear()

            print(
                f"[CONNECT FAILED] {reason_code}",
                flush=True
            )

    def on_disconnect(
        client, userdata, flags, reason_code, properties
    ):

        connected.clear()

        print(
            f"[DISCONNECTED] {reason_code}",
            flush=True
        )

    client.on_connect = on_connect
    client.on_disconnect = on_disconnect

    client.tls_set(
        ca_certs=f"{PKI_DIR}/ca.crt",
        certfile=f"{PKI_DIR}/logshipper.crt",
        keyfile=f"{PKI_DIR}/logshipper.key",
        cert_reqs=ssl.CERT_REQUIRED,
        tls_version=ssl.PROTOCOL_TLS_CLIENT
    )

    client.tls_insecure_set(False)

    client.reconnect_delay_set(
        min_delay=1,
        max_delay=30
    )

    client.connect_async(
        MQTT_HOST,
        MQTT_PORT,
        keepalive=60
    )

    client.loop_start()

    print(f"[MODE] {MODE}", flush=True)
    print(f"[HOST] {HOST}", flush=True)
    print(f"[TOPIC] {TOPIC}", flush=True)

    for command in get_sources():

        threading.Thread(
            target=follow,
            args=(command,),
            daemon=True
        ).start()

    try:

        while True:

            event = events.get()

            while True:

                connected.wait()

                try:

                    info = client.publish(
                        TOPIC,
                        json.dumps(event),
                        qos=1
                    )

                    if info.rc != mqtt.MQTT_ERR_SUCCESS:
                        time.sleep(2)
                        continue

                    info.wait_for_publish(timeout=10)

                    if info.is_published():

                        print(
                            f"[SHIPPED] {event['type']} "
                            f"-> {TOPIC}",
                            flush=True
                        )

                        break

                except (RuntimeError, ValueError) as exc:

                    print(
                        f"[PUBLISH ERROR] {exc}",
                        flush=True
                    )

                time.sleep(2)

            events.task_done()

    except KeyboardInterrupt:

        print("[STOPPING]", flush=True)

    finally:

        client.disconnect()
        client.loop_stop()


# ==================================================
# OFFLINE PARSER TEST
# ==================================================

def self_test():

    samples = [
        (
            "New client connected from "
            "172.19.0.4:34311 as sensor01",
            "mqtt_connect"
        ),
        (
            "Denied PUBLISH from sensor01",
            "mqtt_acl_deny"
        ),
        (
            "OpenSSL Error: certificate verify failed",
            "mqtt_tls_fail"
        ),
        (
            "Accepted publickey for syahmi "
            "from 192.168.56.1 port 51435 ssh2",
            "ssh_login"
        ),
        (
            "Invalid user testuser from 192.168.56.1",
            "ssh_invalid_user"
        ),
        (
            "Failed publickey for testuser "
            "from 192.168.56.1",
            "ssh_fail"
        ),
        (
            "[UFW BLOCK] SRC=192.168.56.1 "
            "DST=192.168.56.102 DPT=8080",
            "fw_block"
        ),
        (
            "[sshd] Ban 192.168.56.1",
            "f2b_ban"
        )
    ]

    for line, expected in samples:

        event = normalize(line)

        assert event is not None, line
        assert event["type"] == expected, event

        print(f"[PASS] {expected}")
        print(json.dumps(event, indent=2))

    assert normalize("Received PINGREQ from bridge") is None

    print("[PASS] Non-security event ignored")
    print("ALL PARSER TESTS PASSED")


if __name__ == "__main__":

    if "--self-test" in sys.argv:
        self_test()

    else:
        main()