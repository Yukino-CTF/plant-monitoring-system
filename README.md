\# Plant Monitoring System (PMS)



\## IIB20804 - IoT Application Security



\## Project Overview

The Plant Monitoring System monitors soil moisture and automatically

waters a plant using an ESP32, a capacitive soil moisture sensor,

a relay and a water pump.



The system uses oneM2M and MQTT to securely transmit, store

and display plant information.



\## System Architecture



\### Subsystem A - Hardware and Firmware

\- ESP32 microcontroller

\- Capacitive soil moisture sensor

\- Relay module

\- Automatic water pump

\- Local watering and safety controls



\### Subsystem B - Software and Infrastructure

\- Docker Compose

\- Mosquitto MQTT Broker

\- Node-RED

\- Mobius 3.0.1 (oneM2M)

\- MySQL

\- NGINX

\- InfluxDB

\- Grafana



\## Team Responsibilities



| Role | Responsibility |

|------|----------------|

| A1 | Hardware assembly and wiring |

| A2 | ESP32 firmware and safety logic |

| B1 | Infrastructure, platform and security |

| B2 | Node-RED, dashboard and data integration |



\## Communication

\- Device ID: plant01

\- MQTT topic: campus/plant01/telemetry

\- MQTT port: 8883

\- Authentication: Mutual TLS

\- Reporting interval: 10 seconds

\- oneM2M resource: /Mobius/plant01/telemetry



\## Security Features

\- Certificate-based authentication

\- MQTT access control

\- oneM2M Access Control Policies

\- HTTPS communication

\- Network isolation

\- Security monitoring and alerting

\- Incident response and recovery

\- Local pump safety controls



\## Project Status

Under development.

