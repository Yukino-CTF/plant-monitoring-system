import json, os, random, time
import paho.mqtt.client as mqtt
from threading import Event
ready=Event()
client=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id="pms-plant01-simulator")
client.tls_set(ca_certs="/pki/ca.crt",certfile="/pki/plant01.crt",keyfile="/pki/plant01.key")
def connected(c,u,f,rc,p):
    if not rc.is_failure: ready.set()
def disconnected(c,u,f,rc,p): ready.clear()
client.on_connect=connected;client.on_disconnect=disconnected
client.connect_async(os.getenv("MQTT_HOST","mosquitto"),int(os.getenv("MQTT_PORT","8883")),60)
client.loop_start()
moisture=45.0;pump=False
try:
    while True:
        if not ready.wait(15):continue
        pump = moisture < 30 or (pump and moisture < 50)
        moisture=max(0,min(100,moisture+(random.uniform(1,3) if pump else -random.uniform(.2,1))))
        p={"device":"plant01","soil_moisture":round(moisture,1),"pump_status":pump,"ts":int(time.time())}
        info=client.publish("campus/plant01/telemetry",json.dumps(p),qos=1)
        info.wait_for_publish(timeout=10)
        if info.is_published():print("TELEMETRY_SENT",p)
        time.sleep(float(os.getenv("INTERVAL","10")))
finally:client.disconnect();client.loop_stop()
