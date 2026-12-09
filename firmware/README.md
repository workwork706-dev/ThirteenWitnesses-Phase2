# The Chain on the Table: live hardware demo

A flood-insurance payout is triggered by satellite imagery. Three boards and the laptop act out the whole chain:

```
 ESP32 #1 "Sentinel-2 downlink"  --Wi-Fi-->  [attacker in the middle]  -->  laptop ground station  -->  ESP32 #2 payout gate
   real 13-band tiles, sealed                  jury presses a button          seal checks + 13-band        servo, LEDs, buzzer, LCD
   at the source (Ed25519)                     on ESP32 #2                    forensics + verdict
 ESP32-CAM "field drone": photographs a printed map, sealed at capture
```

| Button (ESP32 #2) | What the attacker does in transit | What stops it |
|---|---|---|
| HONEST (GPIO 16) | nothing | gate opens: seal intact + forensics clean |
| SPLICE (32) | pastes a real lake patch ("fake flood") into the tile | seal: the changed 8x8 blocks are shown in red; forensics also fires |
| AI FILL (33) | replaces part of the tile with a Stable Diffusion fill | seal: changed blocks; forensics also fires |
| REPLAY (18) | re-sends an older genuine, correctly signed transmission | sequence number already used |
| STOLEN KEY (19) | forges a tile and signs it with a stolen key | that key was revoked before the signature arrived |
| UNSIGNED (23) | legacy feed without any seal, plus an AI edit | no seal to check: the 13-band forensic detector alone catches it |

Only the honest pass opens the gate. Everything runs through the real verification code and the real detector.

## 1. Laptop (once)
```
python -m tw.edge provision          # demo keys, firmware/*/device_key.h, firmware/tw_downlink/tiles.h
python tools/edge_selftest.py        # every attack through emulated boards; must print N/N passed
python -m tw.edge serve --emulate    # no hardware: open http://localhost:8090 (keys: space, 1-5, c, t)
```

## 2. Arduino IDE (once)
- Boards Manager: **esp32 by Espressif**.
- Library Manager: **Crypto** (Rhys Weatherley), **ESP32Servo** (Kevin Harrington), **LiquidCrystal I2C** (Frank de Brabander).
- In each sketch folder edit `secrets.h`: your phone hotspot name and password. **2.4 GHz only.**

| Sketch | Board setting | Notes |
|---|---|---|
| `tw_downlink` | ESP32 Dev Module, Partition Scheme **Huge APP (3MB No OTA)** | tiles.h is ~2 MB of source; compiling takes a few minutes |
| `tw_cam` | AI Thinker ESP32-CAM | upload through the ESP32-CAM-MB shield |
| `tw_gate` | ESP32 Dev Module | |

Open the Serial Monitor (115200) after each upload:
- downlink and camera must print **`SELFTEST OK`**: the chip produced the exact same Ed25519 signature as the laptop.
  `FAIL` means the byte layout differs: send me the printed line.
- each board prints its IP and the matching `--downlink/--cam/--gate` argument.

## 3. Wiring of ESP32 #2 (gate + attack box)
| Part | Pin |
|---|---|
| Servo signal | GPIO 13. Servo + and - from an **external 5 V supply**; join its GND to the ESP32 GND; 470-1000 uF across the servo supply |
| Green LED / red LED | GPIO 25 / 26, each through 220 ohm to the LED, LED to GND |
| Buzzer | GPIO 27 (+) and GND. Passive buzzer: set `BUZZER_PASSIVE 1` in the sketch |
| LCD 16x2 I2C | VCC to 5V (VIN), GND, SDA 21, SCL 22. Blank screen: turn the blue contrast screw on the back |
| Buttons | one leg to the GPIO, other leg to GND: 32 SPLICE, 33 AI FILL, 18 REPLAY, 19 STOLEN KEY, 23 UNSIGNED, 16 HONEST |

ESP32 #1 needs only USB power. Servo angles: `SERVO_LOCKED` / `SERVO_OPEN` in the sketch.

## 4. Showtime
```
python -m tw.edge serve --downlink http://<downlink IP> --gate http://<gate IP> [--cam http://<cam IP>]
```
Windows asks to allow Python on the network the first time: allow **private networks** (the gate must reach the
laptop on port 8090). Dashboard: http://localhost:8090, full screen (F11). The gate LCD shows `LOCKED` and its IP;
it learns the laptop address automatically from the ground station.

Before going on stage: press Reset on the dashboard, do one honest pass, and record a backup video of a full run.

## Honest framing for the jury
- The downlink is an **edge-node simulator** carrying real Sentinel-2 L1C tiles, not a satellite.
- Demo keys live in the firmware. In production the key is sealed in hardware (ESP32 flash encryption + secure boot,
  or an ATECC608 secure element) and the gate's trust list comes from the operator's PKI. We do **not** enable
  flash encryption/secure boot here: it burns eFuses irreversibly.
- The ground station's receipt clock decides "signed after revocation"; the full system uses an RFC 3161 trusted
  timestamp inside the C2PA manifest for the same decision.
