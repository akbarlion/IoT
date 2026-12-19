// APDH telemetry — Wemos D1 R2 (ESP8266) + DHT22 + GPS NEO-6M
//
// Board Arduino IDE : LOLIN(WEMOS) D1 R2 & mini
// Wiring            : DHT22 DATA -> SCK/D5, GPS TX -> MISO/D6, GPS RX -> MOSI/D7
//                     DHT22 VCC -> 3V3, GPS VCC -> 5V, GND masing-masing ke GND
//
// Alur data:
//   1. Setiap TELEMETRY_INTERVAL_MS, satu record dibuat dan disimpan dulu ke antrean
//      di LittleFS (/queue.jsonl). Nomor sequence baru dianggap terpakai setelah
//      record benar-benar tersimpan, jadi tidak ada sequence yang hangus.
//   2. Saat Wi-Fi tersedia, antrean dikirim satu per satu. Record baru dianggap
//      terkirim setelah Laravel membalas 201 atau 200.
//   3. Record yang ditolak permanen (409) dipindah ke /rejected.jsonl, tidak dibuang
//      diam-diam. 422 (validasi gagal) dicoba ulang dengan jeda panjang dulu, karena
//      biasanya berarti backend belum siap menerima kontrak payload ini; baru dipindah
//      ke /rejected.jsonl setelah MAX_INVALID_ATTEMPTS kali gagal.
//   4. Waktu diambil dari NTP. Kalau NTP belum ada (misalnya di jalan tanpa
//      internet), waktu diambil dari GPS.
//
//   5. Setiap request membawa header X-Signature = HMAC-SHA256(DEVICE_HMAC_SECRET, body)
//      dalam hex huruf kecil. Tanda tangan dihitung saat kirim (di postRecord), atas body
//      persis yang di-POST, jadi record lama di antrean ikut bertanda tangan.
//
// Catatan: hash chain di perangkat BELUM ada di versi ini.

#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClientSecure.h>
#include "root_ca.h"
#include <DHT.h>
#include <LittleFS.h>
#include <SoftwareSerial.h>
#include <TinyGPSPlus.h>
#include <time.h>
#include <sys/time.h>
#include <coredecls.h>   // settimeofday_cb
#include <bearssl/bearssl_hmac.h>
#include "secrets.h"

// ---------- Pin (sesuai label di Wemos D1 R2) ----------
#define DHT_PIN    D5    // SCK/D5  = GPIO14
#define DHT_TYPE   DHT22
#define GPS_RX_PIN D6    // MISO/D6 = GPIO12, menerima dari TX NEO-6M
#define GPS_TX_PIN D7    // MOSI/D7 = GPIO13, mengirim ke RX NEO-6M
#define GPS_BAUD   9600

// ---------- Konfigurasi ----------
const char* TELEMETRY_PATH = "/api/v1/iot/environment/telemetry";
const int   SCHEMA_VERSION = 2;          // v2 = v1 + time_source + objek "gps" bersarang

const unsigned long TELEMETRY_INTERVAL_MS = 30000;
const unsigned long SEND_SPACING_MS       = 300;    // jeda antar record saat menguras antrean
const unsigned long SEND_RETRY_MS         = 15000;  // jeda setelah gagal kirim
const unsigned long INVALID_RETRY_MS      = 300000; // jeda setelah 422 (5 menit)
const uint8_t       MAX_INVALID_ATTEMPTS  = 12;     // 12 x 5 menit = 1 jam, lalu ke /rejected.jsonl
const unsigned long HTTP_TIMEOUT_MS       = 10000;  // 5 detik terbukti terlalu pendek untuk artisan serve
const unsigned long STATUS_PRINT_MS       = 10000;
const unsigned long GPS_MAX_AGE_MS        = 2000;   // data GPS lebih tua dari ini dianggap basi
const time_t        MIN_VALID_TIME        = 1704067200;  // 2024-01-01T00:00:00Z

const char* QUEUE_FILE     = "/queue.jsonl";
const char* QUEUE_POS_FILE = "/queue.pos";
const char* SEQUENCE_FILE  = "/sequence.txt";
const char* REJECTED_FILE  = "/rejected.jsonl";

#define HMAC_SELFTEST 0   // set 1 sekali untuk cek test vector di setup(), lalu kembalikan ke 0

// Didefinisikan di atas karena Arduino IDE membuat prototype fungsi otomatis di awal file;
// kalau enum ini berada di bawah, prototype postRecord() gagal dikompilasi.
enum SendResult { SEND_OK, SEND_RETRY, SEND_INVALID, SEND_REJECTED };

// ---------- Objek global ----------
DHT dht(DHT_PIN, DHT_TYPE);
SoftwareSerial gpsSerial(GPS_RX_PIN, GPS_TX_PIN);
TinyGPSPlus gps;

bool filesystemReady = false;
uint32_t nextSequence = 1;
const char* timeSource = "none";   // "ntp" atau "gps"

unsigned long lastRecordAt = 0;
unsigned long nextSendAt = 0;
unsigned long lastStatusAt = 0;
bool wasWifiConnected = false;
uint8_t invalidAttempts = 0;       // berapa kali record terdepan dibalas 422

// =====================================================================
// GPS
// =====================================================================
void processGps() {
  while (gpsSerial.available() > 0) {
    gps.encode(gpsSerial.read());
  }
}

bool gpsLocationFresh() {
  return gps.location.isValid() && gps.location.age() < GPS_MAX_AGE_MS;
}

// Kalau jam sistem belum valid (belum dapat NTP), pakai waktu dari GPS.
void syncTimeFromGps() {
  if (time(nullptr) >= MIN_VALID_TIME) return;
  if (!gps.date.isValid() || !gps.time.isValid()) return;
  if (gps.time.age() > GPS_MAX_AGE_MS) return;
  if (gps.date.year() < 2024) return;

  struct tm t = {};
  t.tm_year = gps.date.year() - 1900;
  t.tm_mon  = gps.date.month() - 1;
  t.tm_mday = gps.date.day();
  t.tm_hour = gps.time.hour();
  t.tm_min  = gps.time.minute();
  t.tm_sec  = gps.time.second();

  const time_t epoch = mktime(&t);   // TZ sudah UTC (lihat configTime di setup)
  if (epoch < MIN_VALID_TIME) return;

  timeval tv = { epoch, 0 };
  settimeofday(&tv, nullptr);
  timeSource = "gps";
  Serial.println("Jam diset dari GPS.");
}

// =====================================================================
// Waktu
// =====================================================================
bool hasValidTime() {
  return time(nullptr) >= MIN_VALID_TIME;
}

String currentIso8601Utc() {
  const time_t now = time(nullptr);
  struct tm utcTime;
  gmtime_r(&now, &utcTime);
  char buffer[25];
  strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utcTime);
  return String(buffer);
}

// =====================================================================
// File helper
// =====================================================================
uint32_t readUintFile(const char* path, uint32_t fallback) {
  if (!LittleFS.exists(path)) return fallback;
  File f = LittleFS.open(path, "r");
  if (!f) return fallback;
  const uint32_t value = f.parseInt();
  f.close();
  return value;
}

bool writeUintFile(const char* path, uint32_t value) {
  File f = LittleFS.open(path, "w");
  if (!f) return false;
  f.print(value);
  f.close();
  return true;
}

bool appendLine(const char* path, const String& line) {
  File f = LittleFS.open(path, "a");
  if (!f) return false;
  const size_t written = f.print(line) + f.print('\n');
  f.close();
  return written == line.length() + 1;
}

uint32_t sequenceFromLine(const String& line) {
  const int key = line.indexOf("\"sequence\":");
  if (key < 0) return 0;
  return (uint32_t) line.substring(key + 11).toInt();
}

// Setelah restart, sequence berikutnya = max(file sequence, sequence terbesar di antrean + 1).
// Ini menjaga agar record yang sudah tersimpan tidak pernah mendapat nomor ganda.
void recoverSequence() {
  uint32_t seq = readUintFile(SEQUENCE_FILE, 1);
  if (seq == 0) seq = 1;

  if (LittleFS.exists(QUEUE_FILE)) {
    File f = LittleFS.open(QUEUE_FILE, "r");
    while (f && f.available()) {
      const uint32_t s = sequenceFromLine(f.readStringUntil('\n'));
      if (s >= seq) seq = s + 1;
      yield();
    }
    if (f) f.close();
  }

  nextSequence = seq;
  writeUintFile(SEQUENCE_FILE, nextSequence);
}

size_t pendingBytes() {
  if (!LittleFS.exists(QUEUE_FILE)) return 0;
  File f = LittleFS.open(QUEUE_FILE, "r");
  if (!f) return 0;
  const size_t size = f.size();
  f.close();
  const uint32_t pos = readUintFile(QUEUE_POS_FILE, 0);
  return size > pos ? size - pos : 0;
}

// =====================================================================
// Membuat record
// =====================================================================
// Kontrak schema_version 2 (lihat StoreEnvironmentTelemetryRequest di backend APDH):
// {"schema_version":2,"sequence":1,"recorded_at":"...Z","time_source":"ntp","temp":24.6,"humi":71.2,
//  "gps":{"fix_valid":true,"latitude":-6.982912,"longitude":110.409123,"altitude_m":8.2,
//         "speed_kph":24.5,"course_degree":135.0,"satellites":7,"hdop":1.20,"fix_age_ms":1200}}
//
// Kalau belum fix (atau posisi terakhir sudah basi), koordinat TIDAK dikirim sama sekali;
// backend menolak koordinat saat fix_valid=false supaya posisi lama tidak tercatat sebagai baru.
// Arah gerak yang sah 0..360 derajat (sama dengan validasi backend). Nilai di luar itu
// berasal dari kalimat NMEA yang rusak, jadi field course_degree tidak dikirim.
bool courseInRange(double deg) {
  return !isnan(deg) && !isinf(deg) && deg >= 0.0 && deg <= 360.0;
}

// Record lama di antrean bisa saja sudah membawa course_degree di luar rentang
// (dibuat sebelum pengecekan di atas ada). Field itu dibuang sebelum dikirim supaya
// suhu/kelembapan/posisinya tetap masuk, bukan tertahan 422 berulang kali.
bool dropInvalidCourse(String& line) {
  const char* key = ",\"course_degree\":";
  const int start = line.indexOf(key);
  if (start < 0) return false;

  const int valueStart = start + strlen(key);
  int valueEnd = valueStart;
  while (valueEnd < (int) line.length() && line[valueEnd] != ',' && line[valueEnd] != '}') valueEnd++;

  const String value = line.substring(valueStart, valueEnd);
  if (value.length() > 0 && courseInRange(value.toFloat())) return false;

  Serial.print("course_degree tidak sah (");
  Serial.print(value);
  Serial.print(") dibuang. ");
  line.remove(start, valueEnd - start);
  return true;
}

String buildGpsObject() {
  const bool fix = gpsLocationFresh();

  String g;
  g.reserve(200);
  g += "{\"fix_valid\":";
  g += fix ? "true" : "false";

  if (fix) {
    g += ",\"latitude\":";  g += String(gps.location.lat(), 6);
    g += ",\"longitude\":"; g += String(gps.location.lng(), 6);
    if (gps.altitude.isValid()) { g += ",\"altitude_m\":";    g += String(gps.altitude.meters(), 1); }
    if (gps.speed.isValid())    { g += ",\"speed_kph\":";     g += String(gps.speed.kmph(), 1); }
    if (gps.course.isValid() && courseInRange(gps.course.deg())) {
      g += ",\"course_degree\":"; g += String(gps.course.deg(), 1);
    }
  }

  if (gps.satellites.isValid()) { g += ",\"satellites\":"; g += String(gps.satellites.value()); }
  if (gps.hdop.isValid())       { g += ",\"hdop\":";       g += String(gps.hdop.hdop(), 2); }
  // Umur fix terakhir; hanya ada kalau modul pernah mendapat fix sejak boot.
  if (gps.location.isValid())   { g += ",\"fix_age_ms\":"; g += String(gps.location.age()); }

  g += "}";
  return g;
}

String buildPayload(uint32_t sequence, float temperature, float humidity) {
  String p;
  p.reserve(400);
  p += "{\"schema_version\":";  p += SCHEMA_VERSION;
  p += ",\"sequence\":";        p += sequence;
  p += ",\"recorded_at\":\"";   p += currentIso8601Utc();
  p += "\",\"time_source\":\""; p += timeSource;
  p += "\",\"temp\":";          p += String(temperature, 1);
  p += ",\"humi\":";            p += String(humidity, 1);
  p += ",\"gps\":";             p += buildGpsObject();
  p += "}";
  return p;
}

void createRecord() {
  if (!filesystemReady) {
    Serial.println("Record dilewati: LittleFS tidak tersedia.");
    return;
  }
  if (!hasValidTime()) {
    Serial.println("Record ditunda: waktu belum valid (menunggu NTP atau fix GPS).");
    return;
  }

  const float humidity = dht.readHumidity();
  const float temperature = dht.readTemperature();
  if (isnan(humidity) || isnan(temperature)) {
    Serial.println("Record dilewati: gagal membaca DHT22.");
    return;   // sequence tidak terpakai, jadi tidak ada lompatan nomor
  }

  const uint32_t seq = nextSequence;
  const String payload = buildPayload(seq, temperature, humidity);

  // Simpan dulu ke antrean, baru sequence dianggap terpakai.
  if (!appendLine(QUEUE_FILE, payload)) {
    Serial.println("Gagal menyimpan record ke antrean.");
    return;
  }
  nextSequence = seq + 1;
  writeUintFile(SEQUENCE_FILE, nextSequence);

  Serial.print("Record #");
  Serial.print(seq);
  Serial.print(" disimpan: ");
  Serial.println(payload);
}

// =====================================================================
// HMAC-SHA256
// =====================================================================
// key = byte ASCII dari string secret apa adanya; message = body mentah yang dikirim.
// Dua fungsi terpisah (bukan default argument) supaya prototype otomatis Arduino IDE aman.
String hmacSha256HexWithKey(const char* key, const String& body) {
  br_hmac_key_context kc;
  br_hmac_context ctx;
  uint8_t out[32];

  br_hmac_key_init(&kc, &br_sha256_vtable, key, strlen(key));
  br_hmac_init(&ctx, &kc, 0);
  br_hmac_update(&ctx, body.c_str(), body.length());
  br_hmac_out(&ctx, out);

  static const char HEX_CHARS[] = "0123456789abcdef";
  char hex[65];
  for (int i = 0; i < 32; i++) {
    hex[i * 2]     = HEX_CHARS[out[i] >> 4];
    hex[i * 2 + 1] = HEX_CHARS[out[i] & 0x0F];
  }
  hex[64] = '\0';
  return String(hex);
}

String hmacSha256Hex(const String& body) {
  return hmacSha256HexWithKey(DEVICE_HMAC_SECRET, body);
}

// =====================================================================
// Mengirim antrean
// =====================================================================
SendResult postRecord(const String& payload) {
  static BearSSL::X509List trustAnchor(ROOT_CA_PEM);
  static BearSSL::Session tlsSession;
  BearSSL::WiFiClientSecure client;
  client.setTrustAnchors(&trustAnchor);
  client.setSession(&tlsSession);
  HTTPClient http;
  const String url = String(APDH_BASE_URL) + TELEMETRY_PATH;

  if (!http.begin(client, url)) {
    Serial.println("Gagal memulai request.");
    return SEND_RETRY;
  }

  http.setTimeout(HTTP_TIMEOUT_MS);
  http.addHeader("Accept", "application/json");
  http.addHeader("Content-Type", "application/json");
  http.addHeader("X-Device-Uid", DEVICE_UID);
  http.addHeader("Authorization", String("Bearer ") + DEVICE_TOKEN);
  // Ditandatangani saat kirim, atas objek payload yang sama persis dengan yang di-POST.
  http.addHeader("X-Signature", hmacSha256Hex(payload));

  const int status = http.POST(payload);
  if (status < 0) {
    char tlsError[128] = "";
    const int tlsCode = client.getLastSSLError(tlsError, sizeof(tlsError));
    Serial.printf("TLS error %d: %s | heap: %u\n", tlsCode, tlsError, ESP.getFreeHeap());
  }
  const String body = status > 0 ? http.getString() : "";
  http.end();

  Serial.print("HTTP ");
  Serial.print(status);
  if (status <= 0) {
    Serial.print(" (");
    Serial.print(HTTPClient::errorToString(status));
    Serial.print(")");
  }
  if (status == HTTP_CODE_CREATED || status == HTTP_CODE_OK) {
    Serial.print(body.indexOf("\"signed\":true") >= 0 ? " (signed)" : " (unsigned)");
  }
  Serial.println();
  if (body.length() > 0 && status != HTTP_CODE_CREATED && status != HTTP_CODE_OK) {
    Serial.print("Response: ");
    Serial.println(body);
  }

  if (status == HTTP_CODE_CREATED || status == HTTP_CODE_OK) return SEND_OK;
  if (status == HTTP_CODE_CONFLICT) return SEND_REJECTED;   // sequence sama, isi beda
  if (status == 422) return SEND_INVALID;                    // kontrak belum cocok / data di luar rentang
  return SEND_RETRY;   // 401, 429, 5xx, timeout, jaringan putus
}

// Mengirim satu record terdepan dari antrean.
void sendNextQueued() {
  if (!LittleFS.exists(QUEUE_FILE)) return;

  File f = LittleFS.open(QUEUE_FILE, "r");
  if (!f) return;

  const uint32_t pos = readUintFile(QUEUE_POS_FILE, 0);
  if (pos >= f.size()) {
    // Antrean habis: kosongkan file.
    f.close();
    LittleFS.remove(QUEUE_FILE);
    writeUintFile(QUEUE_POS_FILE, 0);
    return;
  }

  f.seek(pos);
  String line = f.readStringUntil('\n');
  const uint32_t nextPos = f.position();
  f.close();

  line.trim();
  if (line.length() == 0) {
    writeUintFile(QUEUE_POS_FILE, nextPos);
    return;
  }

  Serial.print("Mengirim sequence ");
  Serial.print(sequenceFromLine(line));
  Serial.print("... ");
  dropInvalidCourse(line);

  const SendResult result = postRecord(line);

  if (result == SEND_INVALID) {
    Serial.print("Payload yang ditolak: ");
    Serial.println(line);
    invalidAttempts++;
    if (invalidAttempts < MAX_INVALID_ATTEMPTS) {
      Serial.print("Record dibalas 422 (percobaan ");
      Serial.print(invalidAttempts);
      Serial.print("/");
      Serial.print(MAX_INVALID_ATTEMPTS);
      Serial.println("). Ditahan di antrean, cek kontrak payload di backend.");
      nextSendAt = millis() + INVALID_RETRY_MS;
      return;
    }
    Serial.println("Record tetap 422 setelah batas percobaan.");
  }

  if (result == SEND_OK) {
    invalidAttempts = 0;
    writeUintFile(QUEUE_POS_FILE, nextPos);
    nextSendAt = millis() + SEND_SPACING_MS;
  } else if (result == SEND_REJECTED || result == SEND_INVALID) {
    invalidAttempts = 0;
    appendLine(REJECTED_FILE, line);
    writeUintFile(QUEUE_POS_FILE, nextPos);
    Serial.println("Record ditolak permanen, dipindah ke /rejected.jsonl.");
    nextSendAt = millis() + SEND_SPACING_MS;
  } else {
    nextSendAt = millis() + SEND_RETRY_MS;
  }
}

// =====================================================================
// Wi-Fi (tidak memblokir)
// =====================================================================
void maintainWiFi() {
  const bool connected = WiFi.status() == WL_CONNECTED;
  if (connected && !wasWifiConnected) {
    Serial.print("Wi-Fi terhubung, IP: ");
    Serial.println(WiFi.localIP());
    nextSendAt = millis();
  } else if (!connected && wasWifiConnected) {
    Serial.println("Wi-Fi terputus. Record tetap disimpan di antrean.");
  }
  wasWifiConnected = connected;
}

void printStatus() {
  Serial.print("[status] Wi-Fi: ");
  Serial.print(WiFi.status() == WL_CONNECTED ? "ya" : "tidak");
  Serial.print(" | waktu: ");
  Serial.print(hasValidTime() ? currentIso8601Utc() : String("belum valid"));
  Serial.print(" (");
  Serial.print(timeSource);
  Serial.print(") | GPS: ");
  if (gpsLocationFresh()) {
    Serial.print(gps.location.lat(), 6);
    Serial.print(", ");
    Serial.print(gps.location.lng(), 6);
  } else {
    Serial.print("belum fix");
  }
  Serial.print(" | satelit: ");
  Serial.print(gps.satellites.isValid() ? gps.satellites.value() : 0);
  Serial.print(" | char GPS: ");
  Serial.print(gps.charsProcessed());
  Serial.print(" | antrean: ");
  Serial.print(pendingBytes());
  Serial.println(" byte");
}

// =====================================================================
// Setup & loop
// =====================================================================
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println("APDH telemetry - Wemos D1 R2");

#if HMAC_SELFTEST
  {
    // Key DUMMY dari kontrak backend, bukan secret asli.
    const String body = "{\"schema_version\":2,\"sequence\":1,\"recorded_at\":\"2026-12-18T04:00:00Z\",\"time_source\":\"ntp\",\"temp\":26.5,\"humi\":49.2,\"gps\":{\"fix_valid\":false,\"satellites\":0,\"hdop\":99.99}}";
    const String got = hmacSha256HexWithKey("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", body);
    Serial.print("HMAC selftest: ");
    Serial.println(got == "b9385509089b659ebf6237fd599aaec419c5c76f510667578cd355de601177ef" ? "OK" : "GAGAL");
  }
#endif

  dht.begin();
  gpsSerial.begin(GPS_BAUD);
  Serial.println("NEO-6M 9600 baud (RX MISO/D6, TX MOSI/D7). DHT22 di SCK/D5.");

  filesystemReady = LittleFS.begin();
  if (!filesystemReady) {
    Serial.println("LittleFS gagal dimuat. Record tidak bisa disimpan.");
  } else {
    recoverSequence();
    Serial.print("Sequence berikutnya: ");
    Serial.println(nextSequence);
  }

  settimeofday_cb([](bool fromSntp) {
    if (fromSntp) timeSource = "ntp";
  });
  configTime(0, 0, "pool.ntp.org", "time.nist.gov");   // TZ = UTC, SNTP jalan di latar

  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);   // tidak menunggu; status dicek di loop
}

void loop() {
  processGps();
  syncTimeFromGps();
  maintainWiFi();

  const unsigned long now = millis();

  if (lastRecordAt == 0 || now - lastRecordAt >= TELEMETRY_INTERVAL_MS) {
    lastRecordAt = now;
    createRecord();
  }

  if (filesystemReady && WiFi.status() == WL_CONNECTED && (long) (now - nextSendAt) >= 0) {
    sendNextQueued();
  }

  if (now - lastStatusAt >= STATUS_PRINT_MS) {
    lastStatusAt = now;
    printStatus();
  }

  yield();
}
