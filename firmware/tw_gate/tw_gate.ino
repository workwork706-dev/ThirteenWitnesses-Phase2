// Thirteen Witnesses - attack box + insurer payout gate (ESP32 DevKit #2).
//  * Attack buttons (to GND): the jury plays the man-in-the-middle. Each press calls the ground station
//    GET /arm?attack=...&fmt=txt, which runs one downlink pass through that attack and answers the verdict.
//  * Payout gate: servo opens ONLY for verified imagery; red LED + buzzer + LCD reason otherwise.
//    The ground station also pushes /gate after passes started from the laptop.
//    Display: 16x2 I2C LCD (PCF8574 backpack, address 0x27 or 0x3F found automatically); line 2 scrolls the reason.
//
// Arduino IDE: Board "ESP32 Dev Module". Library Manager: "ESP32Servo" (Kevin Harrington),
// "LiquidCrystal I2C" (Frank de Brabander). Files next to this sketch: secrets.h (Wi-Fi).
// Wiring: servo signal 13 (servo powered from an EXTERNAL 5 V, grounds joined), green LED 25, red LED 26
// (each through 220 ohm), buzzer 27, LCD VCC 5V / GND / SDA 21 / SCL 22, buttons 32 33 18 19 23 (+16 honest pass) to GND.
#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <ESPmDNS.h>
#include <ESP32Servo.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include "secrets.h"

#define SERVO_PIN 13
#define GREEN_PIN 25
#define RED_PIN 26
#define BUZZER_PIN 27
#define BUZZER_PASSIVE 0     // 0 = active buzzer (beeps on DC), 1 = passive buzzer (needs a tone)
#define SERVO_LOCKED 0       // degrees: adjust to your gate arm
#define SERVO_OPEN 90

struct Btn { int pin; const char* attack; const char* label; bool last; uint32_t t; };
Btn BTN[] = {{32, "splice", "SPLICE", true, 0}, {33, "ai_fill", "AI FILL", true, 0},
             {18, "replay", "REPLAY", true, 0},       {19, "stolen_key", "STOLEN KEY", true, 0},
             {23, "unsigned", "UNSIGNED", true, 0}, {16, "none", "HONEST", true, 0}};
const int NB = sizeof(BTN) / sizeof(BTN[0]);

WebServer server(80);
Servo gate;
LiquidCrystal_I2C* lcd = nullptr;
String scrollText; uint32_t scrollT = 0; int scrollPos = 0;
IPAddress laptop;                      // learnt from the ground station's /hello (no hard-coded IP)
uint16_t laptopPort = 8090;
bool isOpen = false;

static String pad16(const String& s) { String r = s.substring(0, 16); while (r.length() < 16) r += ' '; return r; }

// line 1: headline (+ attack name), line 2: reason, scrolled by loop() when longer than 16 characters
void show(const String& a, const String& b, const String& c) {
  Serial.println(a + " | " + b + " | " + c);
  if (!lcd) return;
  String top = c.length() ? a + " " + c : a;
  lcd->setCursor(0, 0); lcd->print(pad16(top));
  scrollText = b.length() > 16 ? b + "    " : b;
  scrollPos = 0; scrollT = millis();
  lcd->setCursor(0, 1); lcd->print(pad16(b));
}

void scrollTick() {
  if (!lcd || scrollText.length() <= 16 || millis() - scrollT < 350) return;
  scrollT = millis();
  scrollPos = (scrollPos + 1) % scrollText.length();
  String w = scrollText.substring(scrollPos) + scrollText.substring(0, scrollPos);
  lcd->setCursor(0, 1); lcd->print(w.substring(0, 16));
}

void initLcd() {
  Wire.begin(21, 22);
  for (uint8_t a : {0x27, 0x3F}) {
    Wire.beginTransmission(a);
    if (Wire.endTransmission() == 0) {
      lcd = new LiquidCrystal_I2C(a, 16, 2);
      lcd->init(); lcd->backlight();
      Serial.printf("LCD at 0x%02X\n", a);
      return;
    }
  }
  Serial.println("no LCD found at 0x27/0x3F (check wiring; turn the blue contrast pot on the back if blank)");
}

void beep(int ms, int hz) {
  if (BUZZER_PASSIVE) { tone(BUZZER_PIN, hz, ms); delay(ms); }
  else { digitalWrite(BUZZER_PIN, HIGH); delay(ms); digitalWrite(BUZZER_PIN, LOW); }
}

void setGate(bool open, const String& verdict, const String& reason, const String& attack) {
  isOpen = open;
  gate.write(open ? SERVO_OPEN : SERVO_LOCKED);
  digitalWrite(GREEN_PIN, open); digitalWrite(RED_PIN, !open);
  show(open ? "PAID" : "BLOCKED", verdict + ": " + reason, attack);
  if (open) { beep(80, 2400); delay(60); beep(80, 3200); }
  else for (int k = 0; k < 3; k++) { digitalWrite(RED_PIN, LOW); beep(150, 900); digitalWrite(RED_PIN, HIGH); delay(100); }
}

void handleGate() {                    // pushed by the ground station: /gate?s=open|lock&a=VERDICT&b=reason
  bool open = server.arg("s") == "open";
  server.send(200, "text/plain", "ok");
  setGate(open, server.arg("a"), server.arg("b"), "");
}

void handleHello() {
  laptop = server.client().remoteIP();
  if (server.hasArg("port")) laptopPort = server.arg("port").toInt();
  server.send(200, "text/plain", "hello");
  Serial.printf("ground station at %s:%u\n", laptop.toString().c_str(), laptopPort);
}

void fire(const Btn& b) {
  if (laptop == IPAddress(0, 0, 0, 0)) { show("NO LINK", "ground station not seen yet (start tw.edge serve --gate)", b.label); return; }
  show("ATTACK", "intercepting the downlink...", b.label);
  HTTPClient http;
  http.setTimeout(15000);
  http.begin(String("http://") + laptop.toString() + ":" + laptopPort + "/arm?fmt=txt&attack=" + b.attack);
  int code = http.GET();
  String r = code == 200 ? http.getString() : String("ERR|HTTP ") + code + "|";
  http.end();
  int p1 = r.indexOf('|'), p2 = r.indexOf('|', p1 + 1);  // "OPEN|VERDICT|reason"
  String g = r.substring(0, p1), v = r.substring(p1 + 1, p2), why = r.substring(p2 + 1);
  if (g == "ERR") { show("ERROR", v, b.label); return; }
  setGate(g == "OPEN", v, why, b.label);
}

void setup() {
  Serial.begin(115200);
  pinMode(GREEN_PIN, OUTPUT); pinMode(RED_PIN, OUTPUT); pinMode(BUZZER_PIN, OUTPUT);
  for (int k = 0; k < NB; k++) pinMode(BTN[k].pin, INPUT_PULLUP);
  ESP32PWM::allocateTimer(1);
  gate.setPeriodHertz(50);
  gate.attach(SERVO_PIN, 500, 2400);
  gate.write(SERVO_LOCKED);
  digitalWrite(RED_PIN, HIGH);
  initLcd();
  show("PAYOUT GATE", "connecting Wi-Fi...", "");
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) delay(300);
  MDNS.begin("tw-gate");
  server.on("/gate", handleGate);
  server.on("/hello", handleHello);
  server.on("/", []() { server.send(200, "text/plain", isOpen ? "open" : "locked"); });
  server.begin();
  show("LOCKED", WiFi.localIP().toString() + "  payout waits for verified imagery", "");
  Serial.printf("IP %s   ->   python -m tw.edge serve ... --gate http://%s\n", WiFi.localIP().toString().c_str(), WiFi.localIP().toString().c_str());
  beep(60, 2000);
}

void loop() {
  server.handleClient();
  scrollTick();
  for (int k = 0; k < NB; k++) {
    bool v = digitalRead(BTN[k].pin);
    if (v != BTN[k].last && millis() - BTN[k].t > 40) {
      BTN[k].t = millis(); BTN[k].last = v;
      if (v == LOW) fire(BTN[k]);       // pressed (pulled to GND)
    }
  }
}
