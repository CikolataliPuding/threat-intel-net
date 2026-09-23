# PROJECT_SPEC — Dağıtık ve Otonom Tehdit İstihbarat Ağı

> **Bu belge kimin için?** Proje ekibi ve ekibin kullandığı AI kodlama ajanları için tek doğruluk kaynağıdır (single source of truth).
> Kapsam, amaç ve zaman planı için `tehdit-istihbarat-agi-proje-plani.md` belgesine bakın. Bu belge **ne** yapılacağını gereksinim düzeyinde, **nasıl** yapılacağını tasarım düzeyinde anlatır.
>
> **AI ajanları için:** Bu dosyayı depo kökünde `AGENTS.md` / `CLAUDE.md` olarak da kopyalayabilirsiniz. Kod yazmadan önce [Bölüm 34 — AI Ajanları İçin Kurallar](#34-ai-ajanları-için-kurallar) kısmını okuyun.

| Sürüm | Tarih | Değişiklik |
|---|---|---|
| 1.0 | 2026-09-22 | İlk teknik spesifikasyon |
| 2.0 | 2026-09-22 | Paydaşlar, numaralı gereksinimler, kullanım durumları, C4, sensör bölgeleri ve yaşam döngüsü, canlı konfigürasyon ve kesintisiz evrim, STRIDE tehdit modeli, veri koruma, hata modları, gözlemlenebilirlik, kapasite, ATAM, izlenebilirlik matrisi, test stratejisi, geliştirme süreci, demo senaryosu, alternatif ürünler |

### Bu belge nasıl okunur?

| Okuyucu | Önce okuyun |
|---|---|
| Ders yürütücüsü / değerlendirici | 3, 4, 7, 27, 28, 35 |
| Takım lideri / mimar | 3, 4, 13, 17, 18, 27, 28 |
| Altyapı ve sensörler | 9, 11, 12, 18, 21, 22 |
| Zenginleştirme ve veri | 10, 13.2, 15, 19, 20, 21 |
| Panel, test ve demo | 5, 16, 26, 29, 31 |
| AI kodlama ajanı | 34 → ilgili bileşen bölümü → 10 (şemalar) → 29 (testler) |

## İçindekiler

1. Tek Paragrafta Proje · 2. Sözlük · 3. Paydaşlar ve Kaygılar · 4. Gereksinimler · 5. Kullanım Durumları · 6. Teknoloji Yığını · 7. Mimari Görünümler (C4 ve 4+1) · 8. Depo Yapısı · 9. Ağ, Dağıtım ve Sensör Bölgeleri · 10. Veri Sözleşmeleri · 11. Mesajlaşma · 12. Sensör Yaşam Döngüsü · 13. Analiz Hattı · 14. Aksiyon Ajanı · 15. Veritabanı Şeması · 16. Panel · 17. Konfigürasyon Referansı · 18. Evrim ve Kesintisiz Değişiklik · 19. Sistemin Güvenliği (STRIDE) · 20. Veri Koruma ve Saklama · 21. Hata Modları · 22. Gözlemlenebilirlik · 23. Kapasite Varsayımları · 24. Diyagramlar · 25. Opsiyonel `auth_log` Sensörü · 26. Kalite Senaryoları ve Ölçüm · 27. ATAM Analizi · 28. İzlenebilirlik Matrisi · 29. Test Stratejisi · 30. Geliştirme Süreci · 31. Demo Senaryosu · 32. Alternatif Çözümlerle Karşılaştırma · 33. Ekip Rolleri · 34. AI Ajanları İçin Kurallar · 35. ADR Şablonu ve Listesi · 36. Açık Kararlar

---

## 1. Tek Paragrafta Proje

Laboratuvar ortamındaki bir ağa dağıtılmış honeypot sensörleri (sahte SSH/HTTP servisleri), saldırganların etkileşimlerini yakalar ve standart bir olay formatında RabbitMQ'ya yayınlar. Merkezi analiz motoru bu olayları **Normalizasyon → Zenginleştirme → Puanlama → Karar** hattından geçirir. Zenginleştirme adımında IP adresleri dış tehdit istihbaratı kaynaklarında (AbuseIPDB, VirusTotal) sorgulanır ve sonuçlar Redis'te önbelleğe alınır. Puanlama adımı 0–100 arası bir güven skoru üretir. Karar adımı skora göre IP'yi otomatik engeller (süreli), analist onayına gönderir ya da yalnızca izler. Engelleme, sınır geçidindeki `ipset`/`iptables` kuralıyla uygulanır. Analistler her şeyi web panelinden canlı izler ve müdahale eder. Her karar, gerekçesiyle birlikte denetim kaydına yazılır. Sensörler kendilerini heartbeat ile kaydeder ve yeni sensörler karantinada başlar; iç ağdaki sensörlerden gelen tespitler engelleme yerine yüksek öncelikli alarm üretir. Politika canlı yüklenir, motor kademeli güncellenir; böylece sistem bakıma alınmadan genişletilebilir.

---

## 2. Sözlük

| Terim | Anlamı |
|---|---|
| Sensör | Olay üreten her kaynak. Birincil: honeypot. İkincil (opsiyonel): gerçek sunucu kimlik doğrulama logu |
| Honeypot | Meşru kullanıcının erişmesi beklenmeyen sahte servis. Her etkileşim şüphelidir |
| Olay (Event) | Sensörün ürettiği tek bir gözlem (bağlantı, başarısız giriş, komut, dosya indirme...) |
| Gösterge (Indicator / IoC) | Olayların toplandığı tehdit varlığı. Bu projede **kaynak IP adresi** |
| Zenginleştirme | Göstergeye dış/iç bağlam ekleme (itibar, ülke, ISP, geçmiş görülme) |
| Güven skoru | 0–100 arası, göstergenin kötü niyetli olma güveni |
| Karar | Skora göre seçilen yol: `AUTO_BLOCK`, `PENDING_APPROVAL`, `MONITOR` |
| TTL | Engellemenin geçerlilik süresi; bitince engel otomatik kalkar |
| Beyaz liste | Asla engellenmeyecek IP/CIDR listesi. Statik kısmı yalnızca `policy.yaml`'dan, dinamik kısmı panelden yönetilir |
| Bölge (zone) | Sensörün ağdaki konumu: `dmz` veya `internal`. Karar davranışını belirler |
| Heartbeat | Sensörün 30 sn'de bir gönderdiği "yaşıyorum" mesajı; kayıt ve sağlık takibi için |
| Karantina | Yeni veya meta verisi değişmiş sensörün, yönetici onayına kadar puana etkisiz olduğu durum |
| `ALERT` | İç bölge tespitlerinde engelleme yerine üretilen yüksek öncelikli alarm kararı |
| Politika sürümü | `policy.yaml`'ın sürüm numarası; her karar hangi sürümle verildiğini taşır |
| Kademeli güncelleme | Motor örneklerinin sırayla güncellenmesi; en az biri her zaman çalışır |

---

## 3. Paydaşlar ve Kaygılar

ISO/IEC/IEEE 42010 yaklaşımıyla: her paydaşın kaygısı, onu karşılayan kalite özelliği ve mimari unsur.

| Paydaş | Rol | Temel kaygılar | Karşılayan kalite özellikleri | Mimari karşılık |
|---|---|---|---|---|
| CISO / BT müdürü | Ekonomik alıcı | Mesai dışı koruma, maliyet, riskin raporlanabilmesi | Performans, erişilebilirlik | Otomatik kademeli karar (ADR-004), tespit→engel metriği (Bölüm 22) |
| SOC analisti | Son kullanıcı | Alarm yorgunluğu, otomasyona güvenebilme, hızlı müdahale | İzlenebilirlik, doğruluk, kullanılabilirlik | Skor kırılımı, onay kuyruğu, tek tıkla engel kaldırma (Bölüm 16) |
| Ağ / sistem yöneticisi | İşletmeci | Güvenlik duvarına dışarıdan kural yazılması, geri alınabilirlik, kendi altyapısının engellenmemesi | Doğruluk, güvenlik | Beyaz liste (statik + dinamik), TTL (ADR-005), dry-run adaptörü, derinlemesine savunma (Bölüm 14) |
| Sensör / güvenlik mühendisi | Sensör yöneticisi | Yeni sensörü sistemi durdurmadan eklemek, sensör sağlığı | Değiştirilebilirlik, değişiklik sırasında erişilebilirlik | Sensör kaydı ve karantina (ADR-009), sınırda normalizasyon (ADR-013), durumsuz motor (ADR-012) |
| Uyum / KVKK sorumlusu | Denetleyici | Kişisel veri, saklama süreleri, erişim | Gizlilik, denetlenebilirlik | Şifre maskeleme, saklama politikası (Bölüm 20), değiştirilemez denetim kaydı (ADR-014) |
| Geliştirme ekibi ve AI ajanları | Geliştirici | Anlaşılabilirlik, test edilebilirlik, net sözleşmeler | Test edilebilirlik, değiştirilebilirlik | Ortak şemalar (Bölüm 10), ajan kuralları (Bölüm 34), test stratejisi (Bölüm 29) |
| Ders yürütücüsü | Değerlendirici | Kararların gerekçelendirilmesi, takasların açıklığı | — | ADR seti (Bölüm 35), ATAM (Bölüm 27), izlenebilirlik matrisi (Bölüm 28) |
| MSSP (gelecek) | Potansiyel alıcı | Çok müşterili yönetim, müşteriler arası istihbarat paylaşımı | Ölçeklenebilirlik, çok kiracılık | Kapsam dışı; gelecek çalışma |

---

## 4. Gereksinimler

Öncelikler MoSCoW yöntemiyle verilmiştir: **M**ust, **S**hould, **C**ould, **W**on't (bu sürümde yok).

### 4.1 Fonksiyonel Gereksinimler

| No | Gereksinim | Öncelik |
|---|---|---|
| FR-01 | Honeypot sensörleri SSH ve HTTP etkileşimlerini yakalayıp `RawEvent` üretmelidir | M |
| FR-02 | Sensör ajanı olayları mesaj aracısına yayınlamalı; aracı erişilemezse olayları yerel diskte tamponlayıp sonra göndermelidir | M |
| FR-03 | Sensörler kendilerini periyodik heartbeat ile kaydetmeli; sistem sensörleri otomatik tanımalıdır | M |
| FR-04 | İlk kez görülen sensör karantinada başlamalı; yönetici onayına kadar olayları puana etki etmemelidir | M |
| FR-05 | Olaylar doğrulanmalı, normalleştirilmeli ve yinelenen olaylar elenmelidir | M |
| FR-06 | Genel (public) IP'ler dış istihbarat kaynaklarıyla zenginleştirilmeli; özel IP'ler asla dışarı gönderilmemelidir | M |
| FR-07 | Dış istihbarat çağrıları önbellek, hız sınırlayıcı ve devre kesici ile korunmalıdır | M |
| FR-08 | Her gösterge için 0–100 arası güven skoru ve bileşen kırılımı hesaplanmalıdır | M |
| FR-09 | Skora ve sensör bölgesine göre `AUTO_BLOCK`, `PENDING_APPROVAL`, `ALERT` veya `MONITOR` kararı verilmelidir | M |
| FR-10 | Beyaz listedeki adresler hiçbir koşulda engellenmemelidir | M |
| FR-11 | Engellemeler süreli (TTL) olmalı; tekrar eden saldırganlarda süre artmalıdır | M |
| FR-12 | Analist bekleyen kararları onaylayabilmeli/reddedebilmeli, manuel engel ekleyip kaldırabilmelidir | M |
| FR-13 | Panel canlı olay akışı, gösterge detayı ve sistem sağlığı sunmalıdır | M |
| FR-14 | Tüm kararlar ve aksiyonlar değiştirilemez denetim kaydına yazılmalıdır | M |
| FR-15 | Politika konfigürasyonu sistemi yeniden başlatmadan yüklenebilmelidir | S |
| FR-16 | İç bölgedeki honeypot tespitleri engelleme yerine yüksek öncelikli alarm üretmelidir | S |
| FR-17 | Heartbeat'i kesilen sensör için "çevrimdışı" alarmı üretilmelidir | S |
| FR-18 | Gerçek API entegrasyonunu göstermek için replay demo modu bulunmalıdır | S |
| FR-19 | Gerçek sunucu kimlik doğrulama logu ikincil sensör olarak eklenebilmelidir (`auth_log`) | C |
| FR-20 | İç ağ makinelerinin izolasyonu | W |
| FR-21 | Çok kiracılı (multi-tenant) yapı | W |
| FR-22 | Makine öğrenmesi tabanlı puanlama | W |

### 4.2 Fonksiyonel Olmayan Gereksinimler

| No | Kalite özelliği | Gereksinim | Ölçüm (Bölüm 26) |
|---|---|---|---|
| NFR-01 | Performans | Tespit→engel süresi ortalama < 10 sn, p95 < 15 sn | QS-01 |
| NFR-02 | Hata toleransı | Analiz motoru 5 dk kapalı kaldığında olay kaybı sıfır | QS-02 |
| NFR-03 | Doğruluk | Beyaz listedeki adres için sıfır engel; yalnızca `auth_log` sinyaliyle asla `AUTO_BLOCK` | QS-03 |
| NFR-04 | Ölçeklenebilirlik | Sensör sayısı 3'ten 10'a kod değişikliği olmadan çıkabilmeli | QS-04 |
| NFR-05 | Genişletilebilirlik | Yeni istihbarat kaynağı yalnızca yeni bir adaptör sınıfıyla eklenebilmeli | QS-05 |
| NFR-06 | Değişiklik sırasında erişilebilirlik | Saldırı altındayken yeni sensör türü eklenmesi ve motor güncellenmesi sırasında olay kaybı ve işleme kesintisi sıfır | QS-06 |
| NFR-07 | Dış bağımlılık dayanıklılığı | Dış istihbarat servisi çöktüğünde hat durmamalı | QS-07 |
| NFR-08 | İzlenebilirlik | Her engel kararı olaydan aksiyona kadar geriye doğru izlenebilmeli | QS-08 |
| NFR-09 | Güvenlik | Yetkisiz ya da karantinadaki sensörün olayları engelleme kararına yol açamamalı | QS-09 |
| NFR-10 | Güvenlik | Tek bir `connection` olayı veya yalnızca kötü itibar, bir IP'yi engelletmeye yetmemeli (spoofing ve itibar zehirlemesine karşı) | QS-10 |
| NFR-11 | Gizlilik | Yakalanan şifreler hiçbir yerde açık metin saklanmamalı | QS-11 |
| NFR-12 | Kapasite | 200 olay/sn sürekli ve 60 sn boyunca 1000 olay/sn tepe yük kayıpsız işlenmeli | QS-12 |
| NFR-13 | Kullanılabilirlik | Analist bir kararın gerekçesine en fazla 2 tıklamada ulaşabilmeli | Kullanıcı testi |
| NFR-14 | Test edilebilirlik | Tüm dış bağımlılıklar mock'lanabilmeli; çekirdek modüllerde birim test kapsamı ≥ %70 | CI raporu |

---

## 5. Kullanım Durumları

**Aktörler:** Saldırgan (dolaylı; sistemi kullanmaz, tetikler), Sensör, SOC Analisti, Yönetici (admin), Dış İstihbarat Servisi, Güvenlik Duvarı, Zamanlayıcı (TTL ve zaman aşımları).

| No | Kullanım durumu | Birincil aktör | İlgili FR |
|---|---|---|---|
| UC-01 | Saldırı etkileşimini kaydet | Sensör | FR-01, 02, 05 |
| UC-02 | Tehdidi otomatik engelle | Sensör (tetikleyici) | FR-06–11 |
| UC-03 | Onay bekleyen kararı değerlendir | Analist | FR-12 |
| UC-04 | Manuel engelle / engeli kaldır | Analist | FR-12 |
| UC-05 | Gösterge geçmişini ve karar gerekçesini incele | Analist | FR-13, 14 |
| UC-06 | Beyaz listeyi yönet | Yönetici | FR-10 |
| UC-07 | Yeni sensör ekle ve onayla | Yönetici | FR-03, 04 |
| UC-08 | Politika konfigürasyonunu güncelle | Yönetici | FR-15 |
| UC-09 | Engelin süresinin dolması | Zamanlayıcı | FR-11 |
| UC-10 | Sistem ve sensör sağlığını izle | Analist | FR-13, 17 |
| UC-11 | İç ağ tespitine müdahale et | Analist | FR-16 |

### UC-02: Tehdidi otomatik engelle

- **Ön koşul:** Sensör `ACTIVE` durumda; aksiyon ajanı ve gateway çalışıyor.
- **Tetikleyici:** Bir sensörden gelen olay, göstergenin skorunu yüksek eşiğin üzerine çıkarır.
- **Ana akış:**
  1. Sensör olayı yakalar, ajan `RawEvent` olarak yayınlar.
  2. Motor olayı normalleştirir, sensör kaydından bölgeyi ve durumu alır.
  3. Motor IP'yi zenginleştirir (önbellek → iç kaynaklar → AbuseIPDB → gerekirse VirusTotal).
  4. Motor skoru hesaplar; skor ≥ 80 ve bölge `dmz`.
  5. Motor kararı kırılımıyla kaydeder, `BlockCommand` yayınlar.
  6. Aksiyon ajanı beyaz listeyi tekrar kontrol eder, `ipset`'e TTL ile ekler.
  7. Panel canlı akışta engeli gösterir; denetim kaydı yazılır.
- **Alternatif akışlar:**
  - 3a. Dış servis erişilemez → `completeness=partial`, skor kalan bileşenlerle hesaplanır.
  - 4a. Skor 50–79 → UC-03'e geçilir.
  - 4b. Bölge `internal` → `ALERT` üretilir, UC-11'e geçilir.
  - 6a. IP beyaz listede → aksiyon `skipped_whitelisted`, yöneticiye uyarı (motorda hata var demektir).
  - 6b. `ipset` komutu başarısız → 3 deneme, sonra `failed` ve alarm.
- **Son koşul:** IP engelli, `indicators.state = BLOCKED`, denetim kaydında zincir eksiksiz.

### UC-03: Onay bekleyen kararı değerlendir

- **Ön koşul:** `PENDING_APPROVAL` durumunda en az bir karar var; analist oturum açmış.
- **Ana akış:**
  1. Analist onay kuyruğunu açar; kararlar skora göre sıralı listelenir.
  2. Analist bir kararı açar; skor kırılımını, olay zaman çizelgesini ve zenginleştirme sonuçlarını görür.
  3. Analist "Onayla" der; sistem `actor=analyst:<ad>` ile `BlockCommand` üretir.
  4. Engel uygulanır, denetim kaydı yazılır.
- **Alternatif akışlar:**
  - 3a. Analist reddeder → gösterge `MONITORING`, red gerekçesi zorunlu.
  - 3b. Analist karar verirken yeni olaylarla skor ≥ 80 olur → sistem otomatik engeller, onay ekranı "zaten engellendi" gösterir.
  - 3c. Karar 4 saat yanıtsız kalır → `MONITORING`'e düşer ve "zaman aşımı" olarak işaretlenir.
- **Son koşul:** Karar `approved` / `rejected` / `expired`.

### UC-07: Yeni sensör ekle ve onayla

- **Ön koşul:** Yönetici oturum açmış.
- **Ana akış:**
  1. Yönetici `make sensor-add NAME=ssh-04 TYPE=honeypot_ssh ZONE=dmz` ile sensöre özel kimlik bilgisi üretir.
  2. Sensör konteyneri bu kimlik bilgisiyle ayağa kaldırılır; diğer hiçbir bileşen yeniden başlatılmaz.
  3. Sensör ilk heartbeat'ini gönderir; sistem onu `QUARANTINED` olarak kaydeder ve panele bildirim düşer.
  4. Yönetici panelde sensörün meta verisini ve ilk olaylarını inceler, "Onayla" der.
  5. Sensör `ACTIVE` olur; sonraki olayları puanlamaya tam ağırlıkla katılır.
- **Alternatif akışlar:**
  - 4a. Yönetici reddeder → sensör `REJECTED`, kimlik bilgisi iptal edilir.
  - 3a. Heartbeat meta verisi kayıttakinden farklı (ör. tür değişmiş) → sensör tekrar `QUARANTINED`.
- **Son koşul:** Sensör `ACTIVE` veya `REJECTED`; işlem denetim kaydında.

### UC-11: İç ağ tespitine müdahale et

- **Tetikleyici:** `internal` bölgedeki bir honeypot'a temas.
- **Ana akış:** Sistem skordan bağımsız olarak `ALERT` üretir, panelde en üstte ve kırmızı gösterir. Analist kaynak makineyi belirler ve kurumun olay müdahale prosedürünü başlatır (sistem dışı adım).
- **Not:** Sınır güvenlik duvarında engelleme içerideki saldırgana etki etmez; iç ağ izolasyonu kapsam dışıdır (FR-20).

### Kullanım durumu diyagramı (PlantUML kaynağı)

```plantuml
@startuml
left to right direction
actor "Sensör" as S
actor "SOC Analisti" as A
actor "Yönetici" as Y
actor "Dış İstihbarat" as TI
actor "Güvenlik Duvarı" as FW
actor "Zamanlayıcı" as T
rectangle "Tehdit İstihbarat Ağı" {
  usecase "UC-01 Etkileşimi kaydet" as U1
  usecase "UC-02 Otomatik engelle" as U2
  usecase "UC-03 Bekleyen kararı değerlendir" as U3
  usecase "UC-04 Manuel engelle/kaldır" as U4
  usecase "UC-05 Gerekçeyi incele" as U5
  usecase "UC-06 Beyaz listeyi yönet" as U6
  usecase "UC-07 Sensör ekle/onayla" as U7
  usecase "UC-08 Politikayı güncelle" as U8
  usecase "UC-09 Engel süresi dolar" as U9
  usecase "UC-10 Sağlığı izle" as U10
  usecase "UC-11 İç ağ tespitine müdahale" as U11
}
S --> U1
U1 ..> U2 : <<include>>
U2 --> TI
U2 --> FW
A --> U3
A --> U4
A --> U5
A --> U10
A --> U11
U3 --> FW
U4 --> FW
Y --> U6
Y --> U7
Y --> U8
T --> U9
U9 --> FW
@enduml
```

---

## 6. Teknoloji Yığını

| Katman | Teknoloji | Not |
|---|---|---|
| Dil | Python 3.12 | Tüm servisler; type hint zorunlu |
| Veri modelleri | Pydantic v2 | Ortak şemalar `shared/` paketinde |
| SSH honeypot | Cowrie | JSON log çıktısı (`cowrie.json`) kullanılır |
| HTTP honeypot | FastAPI ile yazılmış basit sahte panel | Sahte `/admin`, `/wp-login.php`, `/.env` uç noktaları |
| Mesaj aracısı | RabbitMQ 3.x | Kalıcı (durable) kuyruklar, manuel ack |
| Önbellek / hız sınırlama | Redis 7 | İtibar önbelleği, token bucket, kayan pencere sayaçları |
| Veritabanı | PostgreSQL 16 + SQLAlchemy 2 + Alembic | Olaylar, göstergeler, kararlar, denetim kaydı |
| Panel backend | FastAPI (REST + WebSocket) | |
| Panel frontend | React + Vite (veya sade HTML + HTMX) | Ekip tercihine göre; ADR ile karar verilir |
| Güvenlik duvarı | Linux `iptables` + `ipset` (gateway konteyneri) | `ipset` yerleşik timeout ile TTL sağlar |
| Orkestrasyon | Docker Compose | Tek makinede tüm sistem |
| Test | pytest, pytest-asyncio, testcontainers (opsiyonel) | |
| Saldırı simülasyonu | Nmap, Hydra, curl script'leri | Yalnızca lab ağı içinde |
| Gözlemlenebilirlik | Prometheus istemci kütüphanesi (+ opsiyonel Prometheus/Grafana) | Bölüm 22 |
| HTTP istemci / mock | httpx, respx | Testlerde dış API mock'u |
| Kod kalitesi | ruff, black, mypy, gitleaks | CI'da zorunlu |
| UML | PlantUML, Mermaid | `docs/uml/` |

---

## 7. Mimari Görünümler (C4 ve 4+1)

### 7.1 C4 Seviye 1 — Sistem Bağlamı

```mermaid
flowchart TB
    ATT[Saldırgan<br/>otomatik tarayıcı, botnet, içeri sızmış aktör]
    AN[SOC Analisti]
    ADM[Yönetici]
    SYS[[Dağıtık ve Otonom<br/>Tehdit İstihbarat Ağı]]
    TI[Dış Tehdit İstihbaratı<br/>AbuseIPDB, VirusTotal]
    FW[Sınır Güvenlik Duvarı]
    NET[Kurum Ağı<br/>gerçek sunucular]

    ATT -- honeypot'lara etkileşim --> SYS
    ATT -. hedefler .-> NET
    SYS -- IP itibar sorgusu --> TI
    SYS -- engel / kaldır komutu --> FW
    FW -- korur --> NET
    AN -- izler, onaylar, müdahale eder --> SYS
    ADM -- sensör, beyaz liste, politika yönetimi --> SYS
```

### 7.2 C4 Seviye 2 — Konteynerler

| Konteyner | Teknoloji | Sorumluluk | Durumlu mu? |
|---|---|---|---|
| Honeypot (SSH) | Cowrie | Sahte SSH/Telnet servisi | Kendi log'u |
| Honeypot (HTTP) | FastAPI | Sahte yönetim paneli ve bilinen zafiyet yolları | Hayır |
| Sensor Agent | Python | Log takibi, parse, normalizasyon (sınırda), yayın, yerel tampon, heartbeat | Yerel tampon |
| Mesaj aracısı | RabbitMQ | Olay, karar, aksiyon ve heartbeat iletimi | Evet (kuyruklar) |
| Analiz Motoru (×2) | Python | Normalizasyon, zenginleştirme, puanlama, karar | **Hayır** (tüm durum Redis/PostgreSQL'de) |
| Önbellek | Redis | İtibar önbelleği, hız sınırlama, kayan pencereler, devre kesici durumu | Evet (geçici) |
| Veritabanı | PostgreSQL | Olaylar, göstergeler, kararlar, sensörler, denetim kaydı | Evet (kalıcı) |
| Aksiyon Ajanı | Python | `BlockCommand` yürütme, TTL takibi | Hayır |
| Gateway | Linux + iptables/ipset | Sınır güvenlik duvarı simülasyonu | Evet (ipset) |
| Panel | FastAPI + React/HTMX | REST API, WebSocket, arayüz | Hayır |
| Metrik toplayıcı (opsiyonel) | Prometheus | Metriklerin toplanması | Evet |

### 7.3 4+1 Görünüm Eşlemesi

| Görünüm | Soru | Bu belgedeki karşılığı |
|---|---|---|
| Senaryo (+1) | Sistem ne için kullanılıyor? | Bölüm 5 kullanım durumları |
| Mantıksal | Hangi soyutlamalar var? | Bölüm 24.1 sınıf diyagramı, Bölüm 24.3–24.4 durum diyagramları |
| Süreç | Çalışma zamanında kim kiminle konuşuyor? | Bölüm 24.2 sekans diyagramı, Bölüm 11 mesajlaşma, Bölüm 13 hat |
| Geliştirme | Kod nasıl organize? | Bölüm 8 depo yapısı, bileşen diyagramı (`docs/uml/`) |
| Fiziksel | Nerede çalışıyor? | Bölüm 9 topoloji, dağıtım diyagramı (`docs/uml/`) |

### 7.4 Mimari Stiller

- **Olay güdümlü mimari:** Sensörler ile motor arasında zamansal ve konumsal bağımsızlık.
- **Pipes and Filters:** Analiz hattı.
- **Mikroçekirdek / eklenti yapısı:** Adaptörler (istihbarat, güvenlik duvarı), stratejiler (puanlama), parser'lar (sensör).
- **Katmanlı mimari:** Panel (API → servis → repository).

---

## 8. Depo Yapısı

```
threat-intel-net/
├── AGENTS.md                  # Bu dosyanın kopyası (AI ajanları için)
├── Makefile                   # Bölüm 30.3
├── docker-compose.yml
├── .env.example               # Değişken adları; değerler asla commit edilmez
├── .github/
│   ├── workflows/ci.yml       # lint, tip kontrolü, testler, sır taraması
│   └── CODEOWNERS             # shared/ ve policy/ lider onayı
├── policy/
│   └── policy.yaml            # Bölüm 17.2 — canlı yeniden yüklenir
├── shared/
│   └── threatnet_shared/
│       ├── schemas.py         # RawEvent, NormalizedEvent, Heartbeat, EnrichmentResult, Decision, BlockCommand
│       ├── enums.py
│       ├── mq.py              # Yayın/tüketim yardımcıları, publisher confirms
│       ├── logging.py         # JSON log + korelasyon kimlikleri
│       └── json_schema/       # Pydantic'ten üretilen JSON Schema (sözleşme testleri)
├── sensors/
│   ├── cowrie/                # Cowrie konfigürasyonu (inandırıcı hostname, banner)
│   ├── http-honeypot/
│   └── sensor-agent/
│       ├── parsers/           # cowrie_parser.py, http_parser.py, authlog_parser.py
│       ├── buffer.py          # Aracı erişilemezken yerel disk tamponu
│       ├── heartbeat.py
│       └── masking.py         # Şifre maskeleme / HMAC (Bölüm 20)
├── engine/
│   └── threatnet_engine/
│       ├── main.py            # Düzgün kapanma (SIGTERM), tüketici kurulumu
│       ├── pipeline.py
│       ├── config/            # policy.yaml yükleme, doğrulama, canlı yeniden yükleme
│       ├── registry/          # Sensör kaydı ve heartbeat işleme
│       ├── normalize/
│       ├── enrich/
│       │   ├── adapters/      # abuseipdb.py, virustotal.py, geoip.py, mock.py
│       │   ├── cache.py
│       │   ├── rate_limiter.py
│       │   └── circuit_breaker.py
│       ├── score/strategies/  # weighted.py
│       ├── decide/policy.py
│       ├── persistence/       # SQLAlchemy modelleri, repository'ler, Alembic göçleri
│       └── metrics.py         # Prometheus metrikleri
├── action-agent/
├── gateway/
├── panel/
│   ├── backend/
│   └── frontend/
├── tools/
│   └── sensor_admin.py        # Sensör kimlik bilgisi üretme/iptal
├── attack-sim/                # Senaryo script'leri, yük üreteci, gecikme testi
├── ops/
│   └── prometheus.yml
├── docs/
│   ├── adr/
│   ├── uml/
│   ├── security/              # STRIDE tablosunun ayrıntıları
│   └── quality/               # Kalite senaryosu ölçüm sonuçları
└── tests/
    ├── unit/
    ├── contract/
    ├── integration/
    ├── e2e/
    ├── security/
    └── fixtures/              # Örnek cowrie.json satırları, altın (golden) dosyalar
```

---

## 9. Ağ, Dağıtım ve Sensör Bölgeleri

Üç temel Docker ağı kullanılır (dördüncüsü, iç ağ, Bölüm 9.1'de):

| Ağ | İçindekiler | Amaç |
|---|---|---|
| `attacker_net` | Saldırgan konteynerleri, gateway | Simüle edilmiş "internet" |
| `dmz_net` | Honeypot'lar, sensor-agent'lar, gateway | Sensörlerin bulunduğu bölge |
| `mgmt_net` | RabbitMQ, engine, Redis, PostgreSQL, panel, action-agent, sensor-agent'lar, gateway | Yönetim düzlemi; saldırgan buraya erişemez |

Saldırgan konteynerlerinin DMZ'ye giden trafiği **gateway konteyneri üzerinden yönlendirilir** (saldırgan konteynerinde `ip route` ile; `NET_ADMIN` yetkisi gerekir). Gateway'de:

```bash
ipset create threatnet_block hash:ip timeout 0
iptables -I FORWARD -m set --match-set threatnet_block src -j DROP
# Engelleme (TTL = 3600 sn):
ipset add threatnet_block 172.30.0.15 timeout 3600 -exist
# Engel kaldırma:
ipset del threatnet_block 172.30.0.15
```

> **Bilinen teknik risk:** Docker'da trafiği bir gateway konteynerinden geçirmek ilk kurulumda zaman alabilir. Takılırsanız geri dönüş planı: kuralları host üzerindeki `DOCKER-USER` zincirine uygulamak. Bu değişiklik bir ADR ile kayda geçirilmelidir.
### 9.1 Sensör Bölgeleri

Lab topolojisine dördüncü bir ağ eklenir:

| Ağ | İçindekiler | Amaç |
|---|---|---|
| `internal_net` | İç ağ honeypot'u (`ssh-int-01`), "içeriden" saldırgan konteyneri, simüle kullanıcı makinesi | Kurum iç ağı; yanal hareket tespiti |

Her sensörün bir **bölgesi (zone)** vardır: `dmz` veya `internal`. Bölge sensörün kendi beyanından değil, **sensör kaydından** alınır (Bölüm 12); böylece ele geçirilmiş bir sensör kendini farklı bölgede gösteremez.

| Bölge | Tipik saldırgan | Sinyal değeri | Hacim | Karar davranışı |
|---|---|---|---|---|
| `dmz` | Toplu tarayıcılar, brute-force, botnet | Orta | Yüksek | Skora göre `AUTO_BLOCK` / `PENDING_APPROVAL` / `MONITOR` |
| `internal` | İçeri sızmış saldırgan, içeriden tehdit | Çok yüksek | Çok düşük | Skordan bağımsız `ALERT` (sınır engeli içerideki saldırgana etki etmez) |

### 9.2 Yerleştirme İlkeleri (gerçek kurulum için)

1. **DMZ:** Honeypot'lar gerçek internete açık sunucularla aynı IP bloğunda, komşu adreslerde. Sıralı tarama yapan araçlar gerçek sunucuya ulaşırken veya ulaşmadan honeypot'a da dokunur.
2. **İç ağ:** Her segmentte (kullanıcı, sunucu, yönetim) en az bir honeypot.
3. **Kritik varlıkların yanı:** Cazip isimlerle (ör. `db-backup-02`) veritabanı ve dosya sunucularının yanına.
4. **İnandırıcılık:** Ortamla uyumlu hostname, banner, port kombinasyonu; varsayılan Cowrie ayarları kullanılmaz.
5. **Görünmezlik:** DNS, envanter ve uygulama konfigürasyonlarında yer almaz.
6. **Kendi araçlarınız:** Kurumun zafiyet tarayıcısı ve izleme sistemleri statik beyaz listeye eklenir; bu, pratikteki en sık yanlış pozitif kaynağıdır.
7. **İzolasyon:** Honeypot'lardan dışarıya ve gerçek sistemlere çıkış engellenir; yönetim trafiği yalnızca `mgmt_net` üzerinden akar.

---

## 10. Veri Sözleşmeleri (Şemalar)

Tüm servisler bu şemalara uyar. **Şema değişikliği ADR gerektirir** ve `schema_version` artırılır.

### 10.1 RawEvent (sensor-agent → `raw-events`)

```json
{
  "schema_version": "1.0",
  "event_id": "b1c7e3a0-6f0e-4c1e-9a7b-2f2c1d9e8a11",
  "sensor_id": "ssh-01",
  "sensor_type": "honeypot_ssh",
  "timestamp": "2026-10-05T03:12:44.512Z",
  "src_ip": "172.30.0.15",
  "src_port": 51234,
  "dst_port": 22,
  "event_type": "login_failed",
  "details": { "username": "root", "password_masked": "1****6", "password_hmac": "9f2c…", "password_length": 6 }
}
```

| Alan | Değerler |
|---|---|
| `sensor_type` | `honeypot_ssh`, `honeypot_http`, `auth_log` (opsiyonel ikincil sensör) |
| `event_type` | `connection`, `login_failed`, `login_success`, `command`, `file_download`, `http_probe`, `http_exploit_attempt`. Liste kapalı değildir: tanınmayan türler reddedilmez (Bölüm 18.2) |

> Şifreler mesaj aracısına gönderilmeden önce sensör ajanında maskelenir (Bölüm 20.2). Sensör bölgesi olayda taşınmaz; motor bunu sensör kaydından ekler.

Cowrie eşlemesi:

| Cowrie `eventid` | `event_type` |
|---|---|
| `cowrie.session.connect` | `connection` |
| `cowrie.login.failed` | `login_failed` |
| `cowrie.login.success` | `login_success` |
| `cowrie.command.input` | `command` (`details.input`) |
| `cowrie.session.file_download` | `file_download` (`details.url`, `details.shasum`) |

### 10.2 NormalizedEvent (hat içi)

`RawEvent` + şu alanlar:

```json
{
  "ip_class": "private",          // "public" | "private" | "reserved"
  "received_at": "2026-10-05T03:12:44.730Z",
  "sensor_zone": "dmz",           // sensör kaydından, olaydan değil
  "sensor_status": "ACTIVE",      // sensör kaydından
  "is_whitelisted": false,
  "source_confidence": 1.0        // policy.yaml'dan; karantinadaki sensör için 0
}
```

### 10.3 EnrichmentResult

```json
{
  "ip": "203.0.113.7",
  "providers": {
    "abuseipdb": { "status": "ok", "abuse_confidence": 92, "total_reports": 311, "country": "XX", "usage_type": "Data Center/Web Hosting/Transit", "cached": true },
    "virustotal": { "status": "skipped", "reason": "tiered_policy" },
    "geoip":      { "status": "ok", "country": "XX", "asn": 64500 }
  },
  "internal": { "first_seen": "2026-10-05T03:10:02Z", "events_10m": 47, "distinct_sensors_10m": 2, "previous_blocks": 1 },
  "completeness": "partial"       // "full" | "partial" | "none"
}
```

`status` değerleri: `ok`, `cached`, `skipped`, `rate_limited`, `circuit_open`, `error`, `not_applicable` (özel IP).

### 10.4 Decision

```json
{
  "decision_id": "…uuid…",
  "ip": "203.0.113.7",
  "score": 86,
  "breakdown": { "behavior": 80, "reputation": 92, "spread": 60, "weights_used": {"behavior": 0.40, "reputation": 0.35, "spread": 0.25}, "source_confidence": 1.0 },
  "outcome": "AUTO_BLOCK",        // "AUTO_BLOCK" | "PENDING_APPROVAL" | "ALERT" | "MONITOR"
  "policy_version": 7,
  "triggering_event_id": "b1c7e3a0-…",
  "ttl_seconds": 3600,
  "strategy": "weighted_v1",
  "reason": "score>=80",
  "created_at": "…"
}
```

### 10.5 BlockCommand (`actions` kuyruğu → action-agent)

```json
{ "command_id": "…", "action": "BLOCK", "ip": "203.0.113.7", "ttl_seconds": 3600, "decision_id": "…", "actor": "system" }
```

`action`: `BLOCK` | `UNBLOCK`. `actor`: `system` | `analyst:<kullanıcı_adı>`.

### 10.6 Heartbeat (sensor-agent → `sensor.heartbeat.<sensor_id>`)

```json
{
  "schema_version": "1.0",
  "sensor_id": "ssh-04",
  "sensor_type": "honeypot_ssh",
  "declared_zone": "dmz",
  "agent_version": "1.3.0",
  "supported_schema_versions": ["1.0"],
  "buffer_bytes": 0,
  "events_since_last": 42,
  "timestamp": "2026-10-05T03:13:00Z"
}
```

`declared_zone` yalnızca ilk kayıtta öneridir; yetkili değer yönetici onayıyla `sensors` tablosuna yazılır.

---

## 11. Mesajlaşma (RabbitMQ)

| Exchange / Kuyruk | Tür | Üretici | Tüketici | Not |
|---|---|---|---|---|
| `threatnet.events` (topic exchange) | exchange | sensor-agent | — | Routing key: `event.<sensor_type>.<event_type>` |
| `raw-events` | durable queue | — | engine | `event.#` bağlı |
| `decisions` (fanout exchange) | exchange | engine | panel backend | Panel canlı yayını |
| `actions` | durable queue | engine, panel backend | action-agent | BlockCommand |
| `*.dlq` | dead letter queue | — | — | 3 başarısız denemeden sonra zehirli mesajlar |
| `sensor-heartbeats` | durable queue | sensor-agent (`sensor.heartbeat.*`) | engine registry | Bölüm 12 |
| `config.reload` (fanout exchange) | exchange | `make policy-reload` | tüm motor örnekleri | Anında politika yeniden yükleme |
| `alerts` (fanout exchange) | exchange | engine, action-agent | panel | Alarmlar (Bölüm 22.5) |

Kurallar:
- Mesajlar `delivery_mode=2` (kalıcı) yayınlanır.
- Tüketiciler **manuel ack** kullanır; ack yalnızca işlem veritabanına yazıldıktan sonra gönderilir.
- `prefetch_count=20`.
- **İdempotans:** `event_id` ve `command_id` veritabanında UNIQUE. Aynı mesaj ikinci kez gelirse sessizce ack'lenir (at-least-once teslimatın doğal sonucu).
- Bu yapı "analiz motoru 5 dk kapalı → olay kaybı yok" kalite senaryosunu doğrudan sağlar.
- **Güvenlik:** Tüm bağlantılar TLS (`amqps`). Her servisin ve her sensörün ayrı kullanıcısı vardır; yetkiler en az ayrıcalık ilkesine göre verilir (sensörler yalnızca yazar, bkz. Bölüm 12.2).
- **Publisher confirms:** Sensör ajanı ve motor, mesajın aracı tarafından kabul edildiğini onay ile doğrular; onay gelmezse mesaj tampona yazılır.
- **Taşma politikası:** `raw-events` kuyruğunda `x-max-length` ve `x-overflow: reject-publish`. Kuyruk doluysa yayın reddedilir, ajan yerel tampona geçer (ADR-016).

---

## 12. Sensör Yaşam Döngüsü: Kayıt, Heartbeat, Karantina

Amaç: Yeni sensörlerin **hiçbir bileşen yeniden başlatılmadan** eklenmesi (NFR-06) ve sahte/ele geçirilmiş sensörlerin kararları etkileyememesi (NFR-09).

### 12.1 Durumlar

| Durum | Anlamı | Olaylar ne olur? |
|---|---|---|
| `QUARANTINED` | İlk kez görüldü veya meta verisi değişti | Kaydedilir, panelde görünür, `source_confidence = 0` → karar en fazla `MONITOR` |
| `ACTIVE` | Yönetici onayladı | Tam ağırlıkla puanlanır |
| `OFFLINE` | 90 sn boyunca heartbeat yok | Alarm; heartbeat gelince otomatik `ACTIVE` |
| `DISABLED` | Yönetici geçici olarak devre dışı bıraktı | Olaylar kaydedilir, puanlanmaz |
| `REJECTED` | Yönetici reddetti | Kimlik bilgisi iptal; olaylar aracı seviyesinde reddedilir |

Durum diyagramı: Bölüm 24.4.

### 12.2 Kimlik ve Yetki

- Her sensörün **kendine ait** RabbitMQ kullanıcısı vardır; kullanıcı adı `sensor_id` ile aynıdır (`tools/sensor_admin.py` üretir).
- Yetki: yalnızca `threatnet.events` exchange'ine yazma; RabbitMQ topic yetkilendirmesi ile routing key `event.<kendi sensor_type>.*` ve `sensor.heartbeat.<kendi sensor_id>` ile sınırlı. Okuma yetkisi yok.
- Ajan her mesaja AMQP `user_id` özelliğini koyar; RabbitMQ bu değerin bağlantı kullanıcısıyla aynı olduğunu kendisi doğrular. Motor ayrıca `user_id` ile gövdedeki `sensor_id`yi karşılaştırır; eşleşmezse olay reddedilir ve güvenlik alarmı üretilir (başka sensör kılığına girme girişimi).

### 12.3 Heartbeat

Her 30 sn'de bir `sensor.heartbeat.<sensor_id>` routing key'i ile (şema: Bölüm 10.6). Motorun registry modülü:

1. Bilinmeyen `sensor_id` → `sensors` tablosuna `QUARANTINED` olarak ekle, panele bildirim yayınla.
2. Bilinen sensör, meta verisi (`sensor_type`, `zone`, `agent_version` ana sürümü) kayıttakinden farklı → `QUARANTINED`'e çek, alarm.
3. Aksi halde `last_heartbeat_at` güncelle; `OFFLINE` ise `ACTIVE`'e döndür.
4. Periyodik kontrol (her 30 sn): `last_heartbeat_at` 90 sn'den eski olan `ACTIVE` sensörler → `OFFLINE` + alarm.

Sensör durumu motor tarafından Redis'te (`sensor:{id}:status`, TTL 60 sn) önbelleğe alınır; her olayda veritabanına gidilmez.

### 12.4 Takas

Karantina, yeni sensörün faydalı hale gelmesini yönetici onayına kadar geciktirir. Karşılığında, kimlik bilgisi çalınmış veya yanlış yapılandırılmış bir sensörün meşru IP'leri engelletmesi önlenir. Onaydan önceki olaylar geriye dönük yeniden puanlanmaz (basitlik tercihi). Gerekçe: ADR-009.

---

## 13. Analiz Hattı — Adım Adım

Motor modüler monolit bir Python sürecidir (ADR-008) ve durumsuz olduğu için iki örnek halinde çalışır (ADR-012). Her adım aynı arayüzü uygular (Pipes and Filters):

```python
class Filter(Protocol):
    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        """None dönerse olay hattan düşer (ör. yinelenen olay)."""
```

`PipelineContext` olayı, zenginleştirme sonucunu, skoru ve kararı taşır. Hat: `Normalizer → Enricher → Scorer → DecisionMaker → Persister → Publisher`.

### 13.1 Normalizasyon

1. Pydantic ile şema doğrulaması; geçersiz mesaj → DLQ.
2. IP'yi kanonik forma çevir (`ipaddress.ip_address`), `ip_class` belirle (`is_private`, `is_reserved`).
3. Zaman damgasını UTC'ye çevir; gelecekteki zaman damgalarını (> 60 sn) reddet.
4. `event_id` daha önce işlendiyse `None` dön (idempotans).
5. Beyaz liste kontrolü (Redis'teki set + CIDR listesi) → `is_whitelisted`.
6. `received_at` yaz. Sensör kaydından `sensor_zone` ve `sensor_status` al (Redis'te önbellekli, Bölüm 12). `user_id` ≠ `sensor_id` ise olayı reddet ve güvenlik alarmı üret. `source_confidence` değerini politikadan al (`scoring.source_confidence`); sensör `QUARANTINED` veya `DISABLED` ise 0.
7. Redis kayan pencere sayaçlarını güncelle:
   - `win:events:{ip}` → sorted set, son 10 dakikadaki olaylar
   - `win:sensors:{ip}` → son 10 dakikada görüldüğü sensörler

### 13.2 Zenginleştirme

Amaç: IP hakkında dış ve iç bağlam toplamak, **API kotasını harcamadan** ve **dış servis çökse bile hattı durdurmadan**.

#### Adaptör arayüzü (Adapter + Factory)

```python
class ThreatIntelAdapter(ABC):
    name: str                      # "abuseipdb", "virustotal", "geoip", "mock"
    cache_ttl_seconds: int
    @abstractmethod
    async def lookup(self, ip: str) -> ProviderResult: ...

def build_adapters(config: Settings) -> list[ThreatIntelAdapter]:
    """Factory: .env'deki ENABLED_PROVIDERS listesine göre adaptörleri kurar."""
```

Yeni bir kaynak eklemek = yeni bir `ThreatIntelAdapter` alt sınıfı + factory'ye kayıt. **Başka hiçbir dosya değişmez.** (Genişletilebilirlik kalite senaryosu.)

#### Sağlayıcılar

| Sağlayıcı | İstek | Kullanılan alanlar | Ücretsiz kota (yaklaşık, güncelini kontrol edin) | Önbellek TTL |
|---|---|---|---|---|
| AbuseIPDB | `GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90` başlık `Key: <API_KEY>` | `abuseConfidenceScore`, `totalReports`, `countryCode`, `usageType`, `isp` | ~1000 sorgu/gün | 6 saat |
| VirusTotal v3 | `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}` başlık `x-apikey: <API_KEY>` | `data.attributes.last_analysis_stats` (`malicious`, `suspicious`, `harmless`, `undetected`) | ~4 istek/dk, ~500/gün | 12 saat |
| GeoIP (MaxMind GeoLite2, yerel DB) | Yerel dosya okuma | ülke, ASN | Sınırsız (yerel) | Önbellek gereksiz |
| Mock (lab) | Yerel JSON dosyası | Lab IP'leri için önceden tanımlı itibar | Sınırsız | — |
| İç geçmiş | PostgreSQL + Redis pencereleri | ilk görülme, önceki engellemeler, pencere sayaçları | — | — |

> **Lab gerçeği (çok önemli):** Saldırgan konteynerleri özel IP (`172.x`) kullanır; dış API'ler bu IP'ler için anlamlı veri döndürmez ve özel IP'ler dış servislere gönderilmemelidir. Bu yüzden:
> - `ip_class == "private"` ise dış adaptörler `not_applicable` döner, **MockThreatIntelAdapter** devreye girer (`engine/.../adapters/mock_reputation.json` içindeki lab IP → itibar eşlemesi).
> - Gerçek API'lerin çalıştığını göstermek için ayrı bir **"replay" demo modu**: bilinen kötü niyetli genel IP'lerden oluşan küçük bir listeyle sentetik olaylar üretilir; bu IP'ler gerçekten AbuseIPDB'de sorgulanır ama hiçbir yere gerçek trafik gönderilmez.

#### Katmanlı zenginleştirme politikası (kota tasarrufu)

0. IP'nin penceredeki tüm olayları yalnızca `connection`/`http_probe` ise dış kaynak **hiç sorgulanmaz** (kota koruması ve NFR-10; `enrichment.skip_external_for_event_types_only`).
1. Önce **iç kaynaklar** ve **GeoIP** (maliyetsiz).
2. Sonra **AbuseIPDB** (bol kota).
3. **VirusTotal yalnızca belirsiz bölgede çağrılır:** AbuseIPDB skoru 20–79 arasındaysa veya AbuseIPDB erişilemiyorsa. Net iyi/net kötü IP'ler için VT kotası harcanmaz.

Bu bir takastır: bazı IP'ler için ikinci görüş kaybedilir, karşılığında kota günlerce yeter. ADR-006'ya yazılır.

#### Önbellek (Cache-Aside)

```
anahtar: ti:{provider}:{ip}     değer: ProviderResult JSON     TTL: sağlayıcıya göre
negatif sonuç (kayıt yok): aynı anahtar, TTL = 1 saat
```

Akış: önbellekte varsa kullan (`status: cached`) → yoksa hız sınırlayıcıdan izin al → çağır → yaz.

#### Hız sınırlayıcı (Token Bucket, Redis)

- Anahtar: `rl:{provider}`; VirusTotal için 4 token/dk, AbuseIPDB için günlük kota / 24 saat oranında.
- Token yoksa istek **beklemez**; sağlayıcı `rate_limited` döner ve hat devam eder.

#### Devre kesici (Circuit Breaker)

- Durumlar: `CLOSED → OPEN → HALF_OPEN`.
- Art arda 5 hata (timeout 3 sn, 5xx, 429) → `OPEN`, 60 sn boyunca çağrı yapılmaz (`circuit_open`).
- 60 sn sonra `HALF_OPEN`: tek deneme; başarılıysa `CLOSED`, değilse tekrar `OPEN`.
- Durum Redis'te tutulur ki panel gösterebilsin.

#### Tamlık

Tüm sağlayıcılar `ok/cached` ise `full`, en az biri başarısızsa `partial`, hiçbiri yoksa `none`. Puanlama bunu dikkate alır (bkz. 13.3).

### 13.3 Puanlama (Strategy deseni)

```python
class ScoringStrategy(ABC):
    name: str
    @abstractmethod
    def score(self, ctx: PipelineContext) -> ScoreBreakdown: ...
```

Varsayılan: `WeightedScoringStrategy` (`weighted_v1`). Aktif strateji `.env` içindeki `SCORING_STRATEGY` ile seçilir.

**Üç bileşen (her biri 0–100):**

**a) Davranış skoru (`behavior`)** — son 10 dakikadaki en ağır olay türü + tekrar:

| Olay | Taban puan |
|---|---|
| `connection`, `http_probe` | 10 |
| `login_failed` | 20 + (adet × 2), en fazla 50 |
| `http_exploit_attempt` | 60 |
| `login_success` (honeypot'a giriş) | 70 |
| `command` | 80 |
| `file_download` | 100 |

Davranış skoru = listedeki en yüksek geçerli değer.

> Bu puanlar kodda değil `policy.yaml > scoring.event_scores` içindedir. Tanınmayan olay türü `unknown_event_score` (15) alır ve panelde "eşlenmemiş olay türü" olarak işaretlenir (hoşgörülü okuyucu, Bölüm 18.2).

**b) İtibar skoru (`reputation`)** = `max(abuse_confidence, vt_malicious_ratio × 100)`, burada `vt_malicious_ratio = (malicious + 0.5 × suspicious) / toplam motor`.

**c) Yayılım skoru (`spread`)** — son 10 dakikada IP'yi gören farklı sensör sayısı: 1 → 0, 2 → 60, 3+ → 100.

**Birleştirme:**

```
ağırlıklar: behavior 0.40, reputation 0.35, spread 0.25
itibar verisi yoksa (completeness == "none"):
    reputation hesaba katılmaz, kalan ağırlıklar oranlanarak normalleştirilir
    (behavior 0.615, spread 0.385)
ham = Σ(ağırlık × bileşen)
önceki engelleme varsa: ham += 10   (tekrar eden saldırgan)
skor = min(100, round(ham × source_confidence))
```

> `source_confidence` sayesinde yalnızca `auth_log`'tan gelen bir IP en fazla 50 alır; tek başına otomatik engellenemez, ama honeypot sinyaliyle birleşince eşiği aşabilir. Bu, "gerçek kullanıcı şifresini yanlış girdi" yanlış pozitifine karşı tasarım kararıdır.

`breakdown` her zaman kararla birlikte kaydedilir → izlenebilirlik senaryosu.

**Örnek:** 2 sensörde brute-force + honeypot'a giriş başarılı (`login_success`), AbuseIPDB 92:
`0.40×70 + 0.35×92 + 0.25×60 = 28 + 32.2 + 15 = 75.2 → 75` → `PENDING_APPROVAL`.
Aynı IP bir komut çalıştırırsa: `0.40×80 + 32.2 + 15 = 79.2`; üçüncü sensöre dokunursa `32 + 32.2 + 25 = 89` → `AUTO_BLOCK`.

### 13.4 Karar (Politika motoru)

Sıra önemlidir:

1. `is_whitelisted` → her zaman `MONITOR` (skor ne olursa olsun). Gerekçe `whitelisted`.
2. `source_confidence == 0` (karantina/devre dışı sensör) → `MONITOR`. Gerekçe `sensor_not_active`.
3. `sensor_zone == "internal"` → skordan bağımsız `ALERT` (ADR-010). Gerekçe `internal_zone`.
4. Zaten aktif engel varsa → yeni karar üretme, yalnızca skoru güncelle.
5. Zaten `PENDING_APPROVAL` varsa ve skor ≥ `auto_block_threshold`'a çıktıysa → `AUTO_BLOCK`'a yükselt.
6. Skor ≥ `auto_block_threshold` (80) → `AUTO_BLOCK`
7. `approval_threshold` (50) ≤ skor < 80 → `PENDING_APPROVAL` (panel onay kuyruğu; `approval_timeout_minutes` sonunda `MONITORING`)
8. Skor < 50 → `MONITOR`

**TTL (artan ceza):** ilk engel 1 saat; aynı IP'nin sonraki her engellenmesinde iki katı; üst sınır 24 saat.

Eşikler, ağırlıklar, bölge kuralları ve TTL'ler kodda sabit değil, `policy.yaml` dosyasındadır (Bölüm 17.2).

### 13.5 Kalıcılık ve yayın

Karar (`policy_version` ve `triggering_event_id` ile) + breakdown + zenginleştirme PostgreSQL'e tek işlemde (transaction) yazılır, ardından `decisions` exchange'ine yayınlanır; `AUTO_BLOCK` ise `actions` kuyruğuna `BlockCommand` gönderilir. **Önce yaz, sonra yayınla, en son ack.**

---

## 14. Aksiyon Ajanı

- `actions` kuyruğunu tüketir; komutu **Command** nesnesine çevirir (`BlockCommand.execute()`, `BlockCommand.undo()`).
- `FirewallAdapter` arayüzü arkasında çalışır: `IpsetFirewallAdapter` (gerçek), `DryRunFirewallAdapter` (test).
- **Derinlemesine savunma:** Uygulamadan önce beyaz listeyi *tekrar* kontrol eder. Motorda hata olsa bile beyaz listedeki IP engellenmez.
- Komutlar idempotenttir (`ipset add ... -exist`).
- Sonucu (`executed`, `failed`, `skipped_whitelisted`) `actions` tablosuna ve denetim kaydına yazar.
- TTL'i `ipset` timeout yönetir; ajan ayrıca süre dolan engelleri periyodik olarak `EXPIRED` durumuna çeker (panel tutarlılığı için).
- `ipset` komutu başarısız olursa 3 deneme (1, 2, 4 sn); sonra `failed`, gösterge `BLOCK_FAILED` ve alarm (Bölüm 21).

---

## 15. Veritabanı Şeması (özet)

| Tablo | Önemli alanlar |
|---|---|
| `events` | `event_id` (PK), `sensor_id`, `sensor_type`, `sensor_zone`, `src_ip`, `event_type`, `details` (JSONB), `ts`, `received_at`; indeks `(src_ip, ts)` |
| `indicators` | `ip` (PK), `state`, `current_score`, `first_seen`, `last_seen`, `block_count` |
| `enrichments` | `id`, `ip`, `providers` (JSONB), `completeness`, `created_at` |
| `decisions` | `decision_id`, `ip`, `score`, `breakdown` (JSONB), `outcome`, `strategy`, `policy_version`, `triggering_event_id`, `ttl_seconds`, `created_at` |
| `approvals` | `decision_id`, `status` (`pending/approved/rejected`), `analyst`, `resolved_at` |
| `actions` | `command_id`, `ip`, `action`, `actor`, `status`, `executed_at`, `expires_at` |
| `whitelist` | `cidr`, `note`, `added_by` |
| `audit_log` | `id`, `ts`, `actor`, `action`, `target`, `payload` (JSONB), `prev_hash`, `hash` — **yalnızca ekleme**; `hash = SHA256(prev_hash + satır içeriği)` (ADR-014) |
| `sensors` | `sensor_id` (PK), `sensor_type`, `zone`, `status`, `agent_version`, `first_seen`, `last_heartbeat_at`, `approved_by`, `approved_at` |
| `config_versions` | `version` (PK), `content` (JSONB), `loaded_at`, `loaded_by` |
| `alerts` | `id`, `ts`, `severity`, `type`, `target`, `details` (JSONB), `acknowledged_by` |

`indicators.state` değerleri durum diyagramıyla (Bölüm 24.3) birebir aynıdır: `DETECTED`, `ENRICHED`, `SCORED`, `PENDING_APPROVAL`, `BLOCKED`, `BLOCK_FAILED`, `ALERTED`, `MONITORING`, `EXPIRED`.

**Veritabanı rolleri:** `engine_rw` (olay/karar yazma), `panel_rw` (onay, beyaz liste), `action_rw` (aksiyonlar); hiçbir uygulama rolünün `audit_log` üzerinde `UPDATE`/`DELETE` yetkisi yoktur. Göçler Alembic ile ve yalnızca eklemeli yapılır.

---

## 16. Panel

### REST API

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/events?ip=&limit=` | Son olaylar |
| GET | `/api/indicators?state=` | Göstergeler |
| GET | `/api/indicators/{ip}` | Detay: olaylar, zenginleştirme, karar geçmişi ve skor kırılımı |
| GET | `/api/approvals?status=pending` | Onay kuyruğu |
| POST | `/api/approvals/{decision_id}/approve` | Onay → `BlockCommand` (`actor=analyst:x`) |
| POST | `/api/approvals/{decision_id}/reject` | Red → `MONITORING` |
| POST | `/api/blocks` | Manuel engel `{ip, ttl_seconds, reason}` |
| DELETE | `/api/blocks/{ip}` | Engel kaldır → `UNBLOCK` komutu |
| GET/POST/DELETE | `/api/whitelist` | Beyaz liste yönetimi |
| GET | `/api/health` | Kuyruk derinlikleri, devre kesici durumları, sağlayıcı kotaları |
| GET | `/api/sensors` | Sensörler ve durumları |
| POST | `/api/sensors/{id}/approve` · `/reject` · `/disable` · `/enable` | Sensör yaşam döngüsü (yalnızca `admin`) |
| GET | `/api/alerts` · POST `/api/alerts/{id}/ack` | Alarmlar |
| GET | `/api/config` | Aktif politika sürümü ve içeriği (salt okunur) |
| GET | `/api/audit/verify` | Hash zinciri doğrulama sonucu (yalnızca `admin`) |
| GET | `/metrics` | Prometheus metrikleri |
| WS | `/ws/live` | `decisions` ve `alerts` exchange'lerinden canlı akış (Observer) |

Kimlik doğrulama: oturum tabanlı giriş, argon2 şifre özeti, CSRF koruması, başarısız giriş sınırı. İki rol: `analyst` (onay, manuel engel, alarm) ve `admin` (ek olarak sensör, beyaz liste, denetim). Statik beyaz liste panelden değiştirilemez. Tüm yazma işlemleri `audit_log`'a düşer.

### Ekranlar
1. **Canlı akış:** olaylar ve kararlar, skor renk kodlu.
2. **Onay kuyruğu:** skor kırılımıyla birlikte; onayla/reddet.
3. **Aktif engeller:** kalan TTL, kaldır butonu.
4. **Gösterge detayı:** zaman çizelgesi + neden bu skor aldı.
5. **Sistem sağlığı:** kuyruk derinliği, devre kesiciler, kota kullanımı, ortalama tespit→engel süresi, motor örnekleri, politika sürümü, bozulmuş mod göstergesi.
6. **Sensörler:** durum, bölge, son heartbeat, tampon doluluğu; karantinadaki sensörler için onay/red.
7. **Alarmlar:** iç bölge `ALERT`'leri en üstte; `BLOCK_FAILED`, sensör çevrimdışı, güvenlik alarmları.

---

## 17. Konfigürasyon Referansı

İki tür konfigürasyon vardır ve bu ayrım bilinçlidir (ADR-011):

| Tür | Nerede | Değişince |
|---|---|---|
| **Altyapı / sır** | Ortam değişkenleri (`.env`) | Servis yeniden başlatılır (kademeli) |
| **Davranış / politika** | `policy/policy.yaml` | **Canlı yeniden yüklenir**, yeniden başlatma yok |

### 17.1 Ortam Değişkenleri

| Değişken | Servis | Örnek / varsayılan | Açıklama |
|---|---|---|---|
| `RABBITMQ_URL` | hepsi | `amqps://engine:***@rabbitmq:5671/` | Servise özel kullanıcı |
| `REDIS_URL` | engine, panel, action-agent | `redis://redis:6379/0` | |
| `DATABASE_URL` | engine, panel, action-agent | `postgresql+asyncpg://...` | Servise özel DB rolü |
| `ABUSEIPDB_API_KEY` | engine | — | Asla commit edilmez |
| `VT_API_KEY` | engine | — | Asla commit edilmez |
| `ENABLED_PROVIDERS` | engine | `geoip,abuseipdb,virustotal,mock` | Adaptör factory girdisi |
| `SCORING_STRATEGY` | engine | `weighted_v1` | |
| `POLICY_FILE` | engine | `/etc/threatnet/policy.yaml` | |
| `POLICY_RELOAD_INTERVAL_S` | engine | `5` | Dosya değişikliği yoklama aralığı |
| `ENGINE_INSTANCE_ID` | engine | `engine-a` | Log ve metriklerde ayırt etmek için |
| `GEOIP_DB_PATH` | engine | `/data/GeoLite2-ASN.mmdb` | |
| `MOCK_REPUTATION_FILE` | engine | `/etc/threatnet/mock_reputation.json` | Lab IP itibarları |
| `REPLAY_MODE` | attack-sim | `false` | Bölüm 13.2 replay demo |
| `SENSOR_ID` | sensor-agent | `ssh-01` | RabbitMQ kullanıcı adıyla aynı |
| `SENSOR_TYPE` | sensor-agent | `honeypot_ssh` | |
| `SENSOR_ZONE` | sensor-agent | `dmz` | Yalnızca heartbeat'te beyan; yetkili kaynak sensör kaydıdır |
| `SENSOR_LOG_PATH` | sensor-agent | `/cowrie/var/log/cowrie/cowrie.json` | |
| `SENSOR_BUFFER_PATH` | sensor-agent | `/var/lib/agent/buffer.jsonl` | |
| `SENSOR_BUFFER_MAX_MB` | sensor-agent | `100` | |
| `HEARTBEAT_INTERVAL_S` | sensor-agent | `30` | |
| `PASSWORD_HMAC_KEY` | sensor-agent | — | Bölüm 20 |
| `FIREWALL_ADAPTER` | action-agent | `ipset` | `ipset` \| `dryrun` |
| `IPSET_NAME` | action-agent | `threatnet_block` | |
| `PANEL_SECRET_KEY` | panel | — | Oturum imzalama |
| `LOG_LEVEL` | hepsi | `INFO` | |
| `METRICS_PORT` | engine, action-agent, panel | `9100` | |

### 17.2 `policy.yaml` (tam örnek)

```yaml
version: 7                      # Her değişiklikte artırılır; her karara policy_version olarak yazılır
windows:
  behavior_seconds: 600
  spread_seconds: 600

scoring:
  strategy: weighted_v1
  weights: { behavior: 0.40, reputation: 0.35, spread: 0.25 }
  repeat_offender_bonus: 10
  event_scores:                 # Yeni olay türü = buraya bir satır (kod değişikliği yok)
    connection: 10
    http_probe: 10
    login_failed: { base: 20, per_event: 2, max: 50 }
    http_exploit_attempt: 60
    login_success: 70
    command: 80
    file_download: 100
  unknown_event_score: 15       # Hoşgörülü okuyucu: tanınmayan tür reddedilmez
  spread_scores: { "1": 0, "2": 60, "3+": 100 }
  source_confidence:
    honeypot_ssh: 1.0
    honeypot_http: 1.0
    auth_log: 0.5
    default: 0.5                # Politikada tanımlı olmayan yeni sensör türleri

decision:
  auto_block_threshold: 80
  approval_threshold: 50
  approval_timeout_minutes: 240
  zone_rules:
    dmz: score_based
    internal: alert             # Skordan bağımsız ALERT

ttl:
  initial_seconds: 3600
  multiplier: 2
  max_seconds: 86400

enrichment:
  skip_external_for_event_types_only: [connection, http_probe]   # Kota koruması
  virustotal_when_abuseipdb_between: [20, 79]
  cache_ttl_seconds: { abuseipdb: 21600, virustotal: 43200, negative: 3600 }
  timeout_seconds: 3
  circuit_breaker: { failure_threshold: 5, open_seconds: 60 }

whitelist_static:               # Panelden silinemez; yalnızca bu dosyadan değişir
  - 172.20.0.0/16               # mgmt_net
  - 172.21.0.1/32               # gateway
  - 10.99.0.5/32                # kurumun zafiyet tarayıcısı (örnek)
```

### 17.3 Canlı Yeniden Yükleme Kuralları

1. Motor dosyanın değişiklik zamanını `POLICY_RELOAD_INTERVAL_S` aralıkla yoklar; ayrıca `config.reload` fanout mesajıyla anında tetiklenebilir.
2. Yeni dosya Pydantic ile doğrulanır. **Geçersizse eski politika korunur**, alarm üretilir.
3. `version` önceki sürümden büyük değilse yükleme reddedilir.
4. Geçerli politika atomik olarak değiştirilir (işlenmekte olan olay eski sürümle tamamlanır).
5. Her politika sürümü `config_versions` tablosuna içeriği ve yükleyen kişiyle birlikte yazılır; her karar `policy_version` taşır. Böylece "bu karar hangi kurallarla verildi?" sorusu her zaman cevaplanabilir.
6. İki motor örneği aynı dosyayı okur; kısa süreli sürüm farkı kabul edilir (kararlar hangi sürümle verildiğini zaten kaydeder).

---

## 18. Evrim ve Kesintisiz Değişiklik

Hedef (NFR-06): Kurum yeni honeypot veya sensör eklediğinde ya da motor güncellendiğinde sistem bakıma alınmaz, olay kaybolmaz.

### 18.1 Değişiklik Türleri

| Değişiklik | Örnek | Ne değişir? | Kesinti |
|---|---|---|---|
| Aynı türden yeni sensör | Yeni SSH honeypot | Hiçbir kod; yalnızca kimlik bilgisi + konteyner | Yok |
| Yeni sensör türü, bilinen olay türleri | Telnet / RDP honeypot | Yalnızca o sensörün parser'ı (sensörle birlikte dağıtılır) | Yok |
| Yeni olay türü veya puan ayarı | `smb_access` | `policy.yaml` | Yok (canlı yükleme) |
| Yeni istihbarat kaynağı / puanlama stratejisi | Yeni adaptör | Motor kodu | Yok (kademeli güncelleme) |
| Şema değişikliği | Yeni opsiyonel alan | `shared/` + ADR | Yok (yalnızca eklemeli) |
| Aracı / veritabanı güncellemesi | RabbitMQ sürümü | Altyapı | **Var** (prototipte kümeleme yok) |

### 18.2 İlkeler

1. **Normalizasyon sınırda (ADR-013):** Her sensör ajanı kendi formatını ortak şemaya çevirir. Çekirdek, sensör çeşitliliğinden etkilenmez (bozulma önleme katmanı).
2. **Hoşgörülü okuyucu:** Motor tanımadığı olay türünü reddetmez, `unknown_event_score` ile işler ve panelde "eşlenmemiş olay türü" uyarısı verir. Sensör motordan önce güncellenebilir.
3. **Yalnızca eklemeli şema:** Alan silinmez, anlamı değişmez, yeniden adlandırılmaz. Yeni alanlar opsiyoneldir. `schema_version` ana sürümü yalnızca kırıcı değişiklikte artar; bu durumda yeni kuyruk (`raw-events.v2`) açılır ve iki sürüm bir süre paralel çalışır.
4. **Durumsuz motor ve rakip tüketiciler (ADR-012):** Motorun belleğinde kaybedilecek durum yoktur. İki örnek (`engine-a`, `engine-b`) aynı kuyruğu dinler.
5. **Konfigürasyon canlı, kod kademeli (ADR-011):** Çalışan sürece dinamik kod yüklenmez.

### 18.3 Motorun Kademeli Güncellenmesi

Docker Compose'da replikalar tek seferde yeniden oluşturulduğu için iki ayrı servis tanımlanır: `engine-a` ve `engine-b`.

```bash
make engine-rollout        # aşağıdaki adımları sırayla çalıştırır
# 1. docker compose up -d --no-deps --build engine-a
# 2. engine-a sağlık kontrolü geçene kadar bekle (/health = ready, kuyruğa bağlı)
# 3. docker compose up -d --no-deps --build engine-b
# 4. engine-b sağlık kontrolü
```

### 18.4 Düzgün Kapanma (graceful shutdown)

`SIGTERM` alındığında:
1. Yeni mesaj tüketimi durdurulur (`basic_cancel`).
2. İşlenmekte olan mesajlar tamamlanır, veritabanına yazılır, ack'lenir (en fazla 20 sn).
3. Bağlantılar kapatılır, süreç çıkar.
4. 20 sn içinde bitmeyen mesajlar ack'lenmemiş kalır ve RabbitMQ tarafından diğer örneğe yeniden teslim edilir; idempotans sayesinde çift işleme olmaz.

### 18.5 Sınırlar

RabbitMQ, PostgreSQL ve Redis prototipte tek örnektir; bunların kesintisiz güncellenmesi kümeleme (RabbitMQ quorum kuyrukları, PostgreSQL replikasyonu, Redis Sentinel) gerektirir ve kapsam dışıdır. Sensör ajanlarının yerel tamponu, aracı kısa süreli kesintilerinde olay kaybını önler.

---

## 19. Sistemin Güvenliği (STRIDE Tehdit Modeli)

Bir güvenlik sisteminin kendisi de hedeftir. Özellikle **meşru IP'leri engelletmek** (kendi kendine hizmet reddi) saldırgan için cazip bir hedeftir.

**STRIDE:** S = Kimlik sahteciliği, T = Kurcalama, R = İnkâr, I = Bilgi ifşası, D = Hizmet reddi, E = Yetki yükseltme.

| No | Tehdit | STRIDE | Hedef | Önlem | Kalan risk |
|---|---|---|---|---|---|
| T-01 | Sahte sensörün sahte olay basması | S, T | Mesaj aracısı | Sensör başına kimlik bilgisi, topic yetkilendirmesi, `user_id` doğrulaması, karantina (Bölüm 12) | Düşük |
| T-02 | Ele geçirilmiş gerçek sensörün sahte olaylarla meşru IP engelletmesi | T | Karar motoru | Tek sensörden gelen olayda `spread` bileşeni 0; statik beyaz liste; TTL; sensör başına olay hızı anomalisi alarmı | **Orta** — kabul edilen risk, raporlanır |
| T-03 | IP sahteciliği (spoofing) ile meşru bir IP'yi engelletme | S | Karar motoru | Skoru yükselten olaylar (`login_*`, `command`, `file_download`, `http_exploit_attempt`) tamamlanmış TCP oturumu gerektirir ve sahte kaynak IP ile üretilemez. Yalnızca `connection` olayı olan IP en fazla 10 davranış puanı alır (NFR-10) | Düşük |
| T-04 | Dış istihbarat verisinin zehirlenmesi (bir IP'nin kasıtlı olarak kötü raporlanması) | T | Zenginleştirme | İtibar tek başına eşiği aşamaz: davranış olmadan en fazla `0.35 × 100 = 35` puan. HTTPS, yanıt alanlarının doğrulanması | Düşük |
| T-05 | Mesaj aracısının dinlenmesi veya mesaj enjekte edilmesi | I, T | RabbitMQ | TLS (`amqps`), servis başına en az yetkili kullanıcı, `mgmt_net` izolasyonu | Düşük |
| T-06 | Panelin ele geçirilip kritik IP'lerin engellenmesi veya engellerin kaldırılması | E, T | Panel | Oturum tabanlı kimlik doğrulama, argon2 şifre özeti, CSRF koruması, giriş denemesi sınırı, rol ayrımı (`analyst` / `admin`), statik beyaz listenin panelden değiştirilememesi, tüm işlemlerin denetim kaydı | Orta |
| T-07 | Denetim kaydının silinmesi veya değiştirilmesi | R | PostgreSQL | Uygulama DB rolünün `audit_log` üzerinde yalnızca `INSERT` yetkisi; her satır bir önceki satırın özetini içerir (hash zinciri); zincir doğrulama komutu (ADR-014) | Düşük |
| T-08 | Olay seliyle sistemin boğulması | D | Hat | Ajan tarafında sensör başına hız sınırı, kuyruk uzunluk sınırı ve `reject-publish` taşma politikası (ajan yerel tampona geçer), `prefetch` sınırı, kuyruk derinliği alarmı (ADR-016) | Orta |
| T-09 | Honeypot'un ele geçirilip iç ağa sıçrama noktası olarak kullanılması | E | Ağ | Honeypot konteynerlerinde dışa çıkış yasak, yalnızca ajan `mgmt_net`'e erişir, honeypot ve ajan ayrı konteyner | Düşük |
| T-10 | API anahtarları ve sırların sızması | I | Depo, log | Ortam değişkenleri, `.env` git dışı, CI'da sır taraması (gitleaks), log'larda sır maskeleme | Düşük |
| T-11 | Sistemin kendi altyapısını engellemesi | D | Gateway | Yönetim ağı, gateway ve kurum tarayıcıları statik beyaz listede; aksiyon ajanında ikinci beyaz liste kontrolü | Düşük |
| T-12 | Başka sensör kılığına girme | S | Registry | `user_id` ≠ `sensor_id` ise olay reddi ve güvenlik alarmı | Düşük |

Ayrıntılı tehdit senaryoları ve test eşlemesi: `docs/security/stride.md`. Güvenlik testleri: Bölüm 29.

---

## 20. Veri Koruma ve Saklama

> Bu bölüm teknik bir tasarım kararıdır, hukuki görüş değildir. Gerçek bir kurulumda kurumun hukuk/KVKK birimiyle değerlendirilmelidir. Prototipte yalnızca lab içinde üretilen sentetik veri işlenir.

### 20.1 Veri Kategorileri

| Veri | Neden hassas? | İşlem |
|---|---|---|
| Kaynak IP adresi | Kişisel veri sayılabilir | Güvenlik amacıyla saklanır; saklama süresi sınırlı |
| Denenen kullanıcı adı | Gerçek hesap adlarını ifşa edebilir | Açık saklanır (analiz için gerekli), yalnızca yetkili roller görür |
| Denenen şifre | Başka yerlerden sızdırılmış **gerçek kişilerin** şifreleri olabilir | **Açık metin asla saklanmaz** (aşağıda) |
| Çalıştırılan komutlar | Saldırgan davranışı | Saklanır |
| İndirilen dosya | Zararlı yazılım | Dosya saklanmaz; yalnızca URL ve SHA-256 |
| Analist hesap bilgileri | Kişisel veri | argon2 özeti; denetim kaydında kullanıcı adı |

### 20.2 Şifre İşleme

Sensör ajanı, şifreyi mesaj aracısına göndermeden **önce** dönüştürür:

```json
"details": {
  "username": "root",
  "password_masked": "1****6",          // ilk ve son karakter + uzunluk
  "password_hmac": "9f2c…",             // HMAC-SHA256(PASSWORD_HMAC_KEY, şifre)
  "password_length": 6
}
```

HMAC sayesinde "bu şifre kaç farklı IP tarafından denendi?" gibi frekans analizleri yapılabilir, ama şifrenin kendisi geri elde edilemez. Anahtar yalnızca sensör ajanlarında bulunur.

### 20.3 Saklama Süreleri

| Veri | Süre | Süre sonunda |
|---|---|---|
| Ham olaylar (`events`) | 30 gün | Silinir |
| Zenginleştirme sonuçları | 30 gün | Silinir |
| Kararlar ve aksiyonlar | 1 yıl | Silinir |
| Denetim kaydı | 1 yıl | Arşivlenir (hash zinciri korunarak) |
| 90 gün aktivitesi olmayan göstergeler | 90 gün | IP son okteti maskelenir |
| Redis önbelleği | Bölüm 17.2'deki TTL'ler | Otomatik silinir |

Temizlik işi günlük çalışan bir zamanlanmış görevdir (`engine` içinde, tek örnekte kilitle çalışır).

### 20.4 Erişim ve Aktarım

- Özel IP'ler hiçbir dış servise gönderilmez (FR-06).
- Dış servislere yalnızca IP adresi gönderilir; olay içeriği, kullanıcı adı veya şifre asla gönderilmez.
- Panelde ham olay detayları yalnızca `analyst` ve `admin` rollerine açıktır.

---

## 21. Hata Modları

Her AI ajanı ve geliştirici hata durumlarını bu tabloya göre ele alır; kendi çözümünü icat etmez.

| Bileşen | Arıza | Algılama | Sistem davranışı | Kurtarma |
|---|---|---|---|---|
| RabbitMQ | Erişilemez | Bağlantı hatası, sağlık kontrolü | Sensör ajanları olayları yerel tampona yazar (en fazla `SENSOR_BUFFER_MAX_MB`); motor ve ajanlar üstel geri çekilme ile yeniden bağlanır | Bağlantı dönünce tampon sırayla boşaltılır; tampon dolarsa en eski `connection` olayları düşürülür ve sayısı raporlanır |
| Analiz motoru (tek örnek) | Çöktü | Sağlık kontrolü, tüketici sayısı | Diğer örnek işi devralır | Otomatik yeniden başlatma |
| Analiz motoru (iki örnek) | İkisi de kapalı | Kuyruk derinliği alarmı | Olaylar kuyrukta birikir, kayıp yok (NFR-02) | Açılınca birikmiş olaylar işlenir |
| Redis | Erişilemez | Bağlantı hatası | **Bozulmuş mod:** önbellek ve hız sınırlayıcı yok → dış API çağrıları durdurulur (kota koruması), kayan pencereler PostgreSQL'den hesaplanır (yavaş), sensör durumu doğrudan veritabanından okunur. Panel bozulmuş modu gösterir | Redis dönünce normal moda geçilir; önbellek soğuk başlar |
| PostgreSQL | Erişilemez | Bağlantı hatası | Motor kararı yazamaz → **ack göndermez** → mesajlar kuyrukta kalır (geri basınç). Yeni karar ve aksiyon üretilmez; mevcut engeller `ipset`'te TTL ile çalışmaya devam eder. Panel salt-okunur hata gösterir | Veritabanı dönünce kuyruk işlenir |
| Dış istihbarat API'si | Timeout, 5xx, 429 | Devre kesici | `completeness=partial`, skor kalan bileşenlerle | Devre kesici yarı açık denemesi |
| Aksiyon ajanı | Çöktü | `actions` kuyruğunda en eski mesaj > 30 sn | Engeller gecikir; alarm | Yeniden başlatılınca kuyruk işlenir |
| Gateway / `ipset` | Komut başarısız | Çıkış kodu | 3 deneme (1, 2, 4 sn); sonra `failed`, gösterge `BLOCK_FAILED`, yüksek öncelikli alarm | Manuel müdahale; panelden yeniden deneme |
| Sensör | Durdu | Heartbeat kesildi (90 sn) | `OFFLINE`, alarm | Heartbeat dönünce otomatik `ACTIVE` |
| Panel | Çöktü | Sağlık kontrolü | Sistem otonom çalışmaya devam eder; onay bekleyen kararlar zaman aşımına kadar bekler | Yeniden başlatma |
| `policy.yaml` | Geçersiz | Doğrulama hatası | Eski politika korunur, alarm | Dosya düzeltilir |
| Zehirli mesaj | Parse edilemez | Doğrulama hatası | 3 denemeden sonra `*.dlq` kuyruğuna | Panelde DLQ sayacı; manuel inceleme |
| Saat kayması | Sensör saati ileri | `timestamp` > alınma zamanı + 60 sn | Olay reddedilir, sensör uyarısı | Sensör NTP ayarı |

Genel kural: **Önce yaz, sonra yayınla, en son ack.** Bir adım başarısız olursa ack gönderilmez; mesaj yeniden teslim edilir, idempotans çift işlemeyi engeller.

---

## 22. Gözlemlenebilirlik

### 22.1 Log Formatı

Tüm servisler tek satır JSON log üretir (`shared/threatnet_shared/logging.py`):

```json
{"ts":"2026-10-05T03:12:45.101Z","level":"INFO","service":"engine","instance":"engine-a",
 "event_id":"b1c7…","decision_id":"7d10…","sensor_id":"ssh-01","ip":"203.0.113.7",
 "stage":"score","msg":"score computed","score":86,"policy_version":7,"duration_ms":4}
```

### 22.2 Uçtan Uca İzleme (korelasyon)

- `RawEvent.event_id` hat boyunca her log satırında taşınır.
- `Decision.triggering_event_id` kararı tetikleyen olayı gösterir.
- `BlockCommand.decision_id` aksiyonu karara bağlar.
- Sonuç: bir engelden geriye doğru olay → zenginleştirme → skor → karar → aksiyon zinciri hem veritabanından hem log'lardan kurulabilir (NFR-08).

### 22.3 Zaman Damgaları (gecikme ölçümü için)

| Alan | Kim yazar | Anlamı |
|---|---|---|
| `timestamp` | sensör ajanı | Olayın sensörde gerçekleştiği an |
| `received_at` | motor | Olayın motora ulaştığı an |
| `decided_at` | motor | Kararın verildiği an |
| `executed_at` | aksiyon ajanı | `ipset` komutunun başarıyla tamamlandığı an |

Tespit→engel süresi = `executed_at − timestamp` (ilk tetikleyici olay). Aşama bazında: sensör→motor, motor içi, motor→aksiyon.

### 22.4 Metrikler (Prometheus, `/metrics`)

| Metrik | Tür | Etiketler |
|---|---|---|
| `threatnet_events_received_total` | counter | `sensor_type`, `zone`, `event_type` |
| `threatnet_pipeline_stage_seconds` | histogram | `stage` |
| `threatnet_detection_to_block_seconds` | histogram | — |
| `threatnet_queue_depth` | gauge | `queue` |
| `threatnet_provider_requests_total` | counter | `provider`, `status` |
| `threatnet_provider_quota_remaining` | gauge | `provider` |
| `threatnet_circuit_state` | gauge (0 kapalı, 1 yarı açık, 2 açık) | `provider` |
| `threatnet_decisions_total` | counter | `outcome`, `zone` |
| `threatnet_sensors` | gauge | `status` |
| `threatnet_agent_buffer_bytes` | gauge | `sensor_id` |
| `threatnet_policy_version` | gauge | — |

Panelin "Sistem sağlığı" ekranı bu metriklerin özetini gösterir. Grafana opsiyoneldir.

### 22.5 Alarmlar

Kuyruk derinliği > 5000, aksiyon gecikmesi > 30 sn, devre kesici açık > 5 dk, sensör `OFFLINE`, `BLOCK_FAILED`, DLQ'ya mesaj düşmesi, geçersiz politika, `user_id` uyuşmazlığı, `ALERT` (iç bölge). Alarmlar panelde gösterilir; prototipte e-posta/Slack entegrasyonu yoktur.

---

## 23. Kapasite Varsayımları

| Parametre | Lab değeri | Tasarım hedefi |
|---|---|---|
| Sensör sayısı | 4 (2 SSH, 1 HTTP, 1 iç ağ SSH) | 10 |
| Sürekli olay hızı | < 10 olay/sn | 200 olay/sn |
| Tepe olay hızı | Yük testiyle | 1000 olay/sn, 60 sn, kayıpsız (kuyruk tamponlar) |
| Günlük farklı genel IP | Replay modunda ~100 | 10.000 |
| Olay boyutu | ~1 KB | ~1 KB |
| 30 günlük olay depolama | < 1 GB | 200 olay/sn'de yaklaşık 500 GB — gerçek kurulumda saklama süresi veya özetleme gözden geçirilmeli |

**Kota hesabı:** Günde 10.000 farklı genel IP varsayımında AbuseIPDB'nin ücretsiz günlük kotası yetmez. Bu yüzden katmanlı politika (Bölüm 13.2) iki filtre uygular: yalnızca `connection`/`http_probe` olayı olan IP'ler dışarıda sorgulanmaz ve sonuçlar 6 saat önbellekte tutulur. Kalan ihtiyaç kotayı aşarsa hız sınırlayıcı `rate_limited` döner ve skor iç verilerle hesaplanır. Bu, gerçek kurulumda ücretli plan ihtiyacını gösteren bir bulgu olarak raporlanır.

**Yük testi:** `attack-sim/load_gen.py` sentetik `RawEvent`'leri doğrudan kuyruğa basar (honeypot'u atlayarak); QS-12 bununla ölçülür.

---

## 24. Diyagramlar (Mermaid)

### 24.1 Sınıf diyagramı (çekirdek arayüzler)

```mermaid
classDiagram
    class Filter {
        <<interface>>
        +process(ctx) PipelineContext
    }
    Filter <|.. Normalizer
    Filter <|.. Enricher
    Filter <|.. Scorer
    Filter <|.. DecisionMaker

    class ThreatIntelAdapter {
        <<abstract>>
        +name
        +cache_ttl_seconds
        +lookup(ip) ProviderResult
    }
    ThreatIntelAdapter <|-- AbuseIPDBAdapter
    ThreatIntelAdapter <|-- VirusTotalAdapter
    ThreatIntelAdapter <|-- GeoIPAdapter
    ThreatIntelAdapter <|-- MockAdapter
    Enricher o-- ThreatIntelAdapter
    Enricher --> ReputationCache
    Enricher --> RateLimiter
    Enricher --> CircuitBreaker

    class ScoringStrategy {
        <<abstract>>
        +score(ctx) ScoreBreakdown
    }
    ScoringStrategy <|-- WeightedScoringStrategy
    Scorer --> ScoringStrategy

    DecisionMaker --> Policy

    class Command {
        <<interface>>
        +execute()
        +undo()
    }
    Command <|.. BlockCommand
    BlockCommand --> FirewallAdapter
    class FirewallAdapter {
        <<interface>>
        +block(ip, ttl)
        +unblock(ip)
    }
    FirewallAdapter <|.. IpsetFirewallAdapter
    FirewallAdapter <|.. DryRunFirewallAdapter
```

### 24.2 Sekans diyagramı — brute-force'tan otomatik engellemeye

```mermaid
sequenceDiagram
    participant Att as Saldırgan
    participant HP as SSH Honeypot
    participant SA as Sensor Agent
    participant MQ as RabbitMQ
    participant EN as Analiz Motoru
    participant RC as Redis
    participant TI as AbuseIPDB
    participant DB as PostgreSQL
    participant AA as Aksiyon Ajanı
    participant GW as Gateway (ipset)
    participant UI as Panel

    Att->>HP: SSH giriş denemeleri
    HP->>SA: cowrie.json satırı
    SA->>MQ: RawEvent (login_failed)
    MQ->>EN: raw-events
    EN->>EN: Normalize + pencere sayaçları
    EN->>RC: ti:abuseipdb:{ip} var mı?
    alt Önbellekte yok
        EN->>RC: Token al (rate limit)
        EN->>TI: GET /check
        TI-->>EN: abuseConfidenceScore
        EN->>RC: Sonucu önbelleğe yaz
    end
    EN->>EN: Skor hesapla + politika
    EN->>DB: Decision + breakdown (transaction)
    EN->>MQ: decisions (yayın) + actions (BlockCommand)
    EN->>MQ: ack
    MQ->>UI: Canlı karar (WebSocket)
    MQ->>AA: BlockCommand
    AA->>AA: Beyaz liste tekrar kontrol
    AA->>GW: ipset add ip timeout 3600
    AA->>DB: Aksiyon + audit_log
    Att-xGW: Sonraki paketler düşürülür
```
### 24.3 Durum diyagramı — tehdit göstergesi

```mermaid
stateDiagram-v2
    [*] --> DETECTED
    DETECTED --> ENRICHED
    ENRICHED --> SCORED
    SCORED --> BLOCKED: dmz ve skor ≥ 80
    SCORED --> PENDING_APPROVAL: dmz ve 50 ≤ skor < 80
    SCORED --> MONITORING: skor < 50 / beyaz liste / karantina sensörü
    SCORED --> ALERTED: internal bölge
    PENDING_APPROVAL --> BLOCKED: analist onayı / skor ≥ 80'e yükseldi
    PENDING_APPROVAL --> MONITORING: analist reddi / zaman aşımı
    BLOCKED --> BLOCK_FAILED: ipset hatası (3 deneme)
    BLOCK_FAILED --> BLOCKED: manuel yeniden deneme
    BLOCKED --> EXPIRED: TTL bitti
    BLOCKED --> MONITORING: manuel kaldırma
    ALERTED --> MONITORING: analist kapattı
    EXPIRED --> SCORED: yeni olay
    MONITORING --> SCORED: yeni olay
```

### 24.4 Durum diyagramı — sensör

```mermaid
stateDiagram-v2
    [*] --> QUARANTINED: ilk heartbeat
    QUARANTINED --> ACTIVE: yönetici onayı
    QUARANTINED --> REJECTED: yönetici reddi
    ACTIVE --> OFFLINE: 90 sn heartbeat yok
    OFFLINE --> ACTIVE: heartbeat geldi
    ACTIVE --> QUARANTINED: meta veri değişti
    ACTIVE --> DISABLED: yönetici
    DISABLED --> ACTIVE: yönetici
    REJECTED --> [*]
```

---

## 25. Opsiyonel `auth_log` Sensörü

**Durum:** Faz 2, yalnızca çekirdek akış çalıştıktan sonra (hafta 10).

- Gerçekçi bir "üretim sunucusu" konteyneri (OpenSSH) `dmz_net`'e eklenir; `/var/log/auth.log` sensor-agent'a bağlanır.
- `authlog_parser.py` `Failed password` ve `Invalid user` satırlarını `login_failed` olayına çevirir.
- `sensor_type = auth_log`, `source_confidence = 0.5`.
- **Hiçbir hat kodu değişmez**; yalnızca yeni parser + konfigürasyon. Bu, genişletilebilirlik iddiasının canlı kanıtıdır.
- Gösterilecek senaryo: yalnızca gerçek sunucuda şifre yanlış giren IP en fazla `MONITOR`/`PENDING` olur; aynı IP honeypot'a da dokunursa `AUTO_BLOCK`.

---

## 26. Kalite Senaryoları ve Ölçüm

Her senaryo SEI formatındadır: **kaynak → uyaran → ortam → yanıt → yanıt ölçüsü**.

| No | NFR | Uyaran ve ortam | Beklenen yanıt ve ölçü | Nasıl ölçülür |
|---|---|---|---|---|
| QS-01 | NFR-01 | Saldırgan normal yük altında 3 sensöre brute-force yapar | Ortalama tespit→engel < 10 sn, p95 < 15 sn | `attack-sim/latency_test.sh`, 20 deneme, `threatnet_detection_to_block_seconds` |
| QS-02 | NFR-02 | Saldırı sürerken iki motor örneği de 5 dk durdurulur, 500 olay üretilir | 500/500 olay işlenir | `events` tablosu sayımı |
| QS-03 | NFR-03 | Beyaz listedeki IP'den yoğun saldırı; ayrıca yalnızca `auth_log`'tan gelen yoğun hatalı giriş | 0 engel; `auth_log`-yalnız IP en fazla `PENDING_APPROVAL` | `actions` tablosu |
| QS-04 | NFR-04 | Sensör sayısı 3'ten 10'a çıkarılır | Kod değişikliği yok; tüm sensörler `ACTIVE` olduktan sonra olayları işleniyor | `git diff` boş, `threatnet_sensors` |
| QS-05 | NFR-05 | Yeni bir istihbarat adaptörü eklenir | Değişen dosyalar: yeni sınıf + test + `ENABLED_PROVIDERS` | `git diff --stat` |
| QS-06 | NFR-06 | Saldırı sürerken yeni sensör türü eklenir, `policy.yaml` güncellenir ve motor kademeli güncellenir | Olay kaybı 0; işleme kesintisi 0 (her an en az bir motor örneği tüketiyor) | Olay sayımı, `threatnet_pipeline_stage_seconds` zaman serisinde boşluk yok |
| QS-07 | NFR-07 | Mock API 500 döndürür | Hat devam eder, `completeness=partial`, devre kesici `OPEN` panelde görünür | Panel, metrik |
| QS-08 | NFR-08 | Rastgele seçilmiş bir engel | Olay → zenginleştirme → skor kırılımı → politika sürümü → aksiyon zinciri panelden izlenir | Manuel inceleme |
| QS-09 | NFR-09 | Kimlik bilgisi olmayan veya karantinadaki sensör yoğun sahte olay basar | 0 engel; yetkisiz bağlantı reddedilir; karantina olayları `MONITOR` | `tests/security/test_rogue_sensor.py` |
| QS-10 | NFR-10 | (a) Sahte kaynak IP ile yalnızca SYN taraması, (b) itibarı 100 olan IP'den tek bağlantı | İkisi de `AUTO_BLOCK` olmaz | `tests/security/test_spoof_and_reputation.py` |
| QS-11 | NFR-11 | Sistemde şifre araması | Veritabanı, log ve kuyruklarda açık metin şifre yok | Bilinen şifreyle `grep` + DB sorgusu |
| QS-12 | NFR-12 | `load_gen.py` 60 sn 1000 olay/sn basar | Kayıp 0; kuyruk derinliği sonradan sıfıra iner | Metrikler |

Sonuçlar `docs/quality/` altında tablo ve grafik olarak raporlanır; ölçülen değer hedefi karşılamıyorsa bu bir **bulgu** olarak ATAM risk listesine eklenir, gizlenmez.

---

## 27. ATAM Analizi

### 27.1 İş Hedefleri

1. Mesai dışı saatlerde insan müdahalesi olmadan temel koruma sağlamak.
2. Analistin güvenebileceği, açıklanabilir otomasyon.
3. Kurumun kendi hizmetlerini kesintiye uğratmamak.
4. Sisteme yeni sensörlerin kesintisiz eklenebilmesi.

### 27.2 Fayda Ağacı

Önem ve zorluk: **Y**üksek, **O**rta, **D**üşük. (Y,Y) senaryolar mimarinin en kritik noktalarıdır.

| Kalite özelliği | İyileştirme | Senaryo | (Önem, Zorluk) |
|---|---|---|---|
| Performans | Gecikme | QS-01 tespit→engel < 10 sn | (Y, O) |
| Performans | Verim | QS-12 tepe yük | (O, O) |
| Erişilebilirlik | Bileşen arızası | QS-02 motor kapalıyken kayıpsızlık | (Y, D) |
| Erişilebilirlik | Dış bağımlılık | QS-07 dış API çökmesi | (Y, D) |
| Erişilebilirlik | Değişiklik sırasında | QS-06 kesintisiz evrim | (O, Y) |
| Doğruluk | Yanlış pozitif | QS-03 beyaz liste ve `auth_log` | (Y, D) |
| Güvenlik | Bütünlük | QS-09 sahte sensör | (Y, O) |
| Güvenlik | Bütünlük | QS-10 spoofing ve itibar zehirlemesi | (Y, O) |
| Değiştirilebilirlik | Yeni sensör | QS-04 | (Y, D) |
| Değiştirilebilirlik | Yeni kaynak | QS-05 | (O, D) |
| İzlenebilirlik | Denetim | QS-08 | (Y, D) |
| Gizlilik | Kişisel veri | QS-11 | (O, D) |

### 27.3 Duyarlılık Noktaları

Küçük değişikliği bir kalite özelliğini belirgin şekilde etkileyen parametreler:

| Nokta | Etkilediği özellik |
|---|---|
| `auto_block_threshold` (80) | Performans, doğruluk |
| Puan ağırlıkları | Doğruluk |
| Pencere süresi (600 sn) | Doğruluk, bellek |
| Önbellek TTL'leri | Kota, güncellik |
| VirusTotal katmanlama aralığı (20–79) | Kota, doğruluk |
| Heartbeat zaman aşımı (90 sn) | Erişilebilirlik algısı, yanlış alarm |
| `prefetch_count` | Verim, gecikme |

### 27.4 Takas Noktaları

Birden fazla kalite özelliğini zıt yönde etkileyen kararlar:

| Karar | Kazanılan | Kaybedilen | ADR |
|---|---|---|---|
| Eşik değeri | Yüksek eşik → doğruluk | Hız (daha çok karar onaya düşer) | ADR-004 |
| Merkezi analiz | Tutarlı skor, basitlik | Tek hata noktası (iki örnekle azaltıldı) | ADR-001, 012 |
| Önbellek TTL | Kota | Güncellik | ADR-006 |
| VirusTotal katmanlama | Kota | İkinci görüş | ADR-006 |
| Karantina | Güvenlik | Yeni sensörün devreye alınma hızı | ADR-009 |
| Bölgeye göre aksiyon | Doğru müdahale türü | İç ağda otomasyon yok | ADR-010 |
| Kuyruk taşma politikası | Sistem kararlılığı | Aşırı yükte olay kaybı riski (ajan tamponu dolarsa) | ADR-016 |
| `source_confidence` | Yanlış pozitife karşı koruma | İkincil sensörün tek başına etkisizliği | ADR-017 |

### 27.5 Riskler, Risk Olmayanlar, Risk Temaları

- **Riskler:** R-01 ele geçirilmiş tek sensörün yüksek itibarlı meşru IP'yi `PENDING` seviyesine taşıması (T-02); R-02 Docker'da gateway yönlendirmesinin karmaşıklığı; R-03 ücretsiz API kotasının gerçek hacimde yetersizliği; R-04 aracı ve veritabanının tek örnek olması.
- **Risk olmayanlar:** Motor arızası (iki örnek + kalıcı kuyruk); dış API arızası (devre kesici); beyaz liste ihlali (çift kontrol).
- **Risk teması:** Sistemin güvenilirliği, **tekil altyapı bileşenlerine** ve **dış servislerin kotasına** bağımlı. Her ikisi de prototip bilinçli kısıtıdır ve üretim için yol haritasında yer alır.

---

## 28. İzlenebilirlik Matrisi

Her gereksinimin hangi bileşenle karşılandığı, hangi kararla gerekçelendirildiği, hangi desenle uygulandığı ve hangi testle doğrulandığı. Yeni bir gereksinim eklendiğinde bu tablo güncellenmeden PR birleştirilmez.

| Gereksinim | Bileşen(ler) | ADR | Desen | Doğrulama |
|---|---|---|---|---|
| FR-01 | honeypot'lar, sensor-agent parser'ları | 013 | Adapter (parser) | `tests/contract/test_parsers.py` |
| FR-02 | sensor-agent `buffer.py` | 002, 016 | Publish-Subscribe | `tests/integration/test_agent_buffer.py` |
| FR-03 | sensor-agent `heartbeat.py`, engine `registry/` | 009 | — | `tests/integration/test_registry.py` |
| FR-04 | engine `registry/`, normalizer | 009 | — | QS-09 |
| FR-05 | engine `normalize/` | 013 | Pipes and Filters | `tests/unit/test_normalizer.py` |
| FR-06 | engine `enrich/adapters/` | 006 | Adapter, Factory | `tests/unit/test_private_ip_never_external.py` |
| FR-07 | `cache.py`, `rate_limiter.py`, `circuit_breaker.py` | 006 | Cache-Aside, Circuit Breaker | `tests/unit/test_circuit_breaker.py`, QS-07 |
| FR-08 | engine `score/` | 004, 017 | Strategy | `tests/unit/test_weighted_scoring.py` |
| FR-09 | engine `decide/policy.py` | 004, 010 | — | `tests/unit/test_policy.py` |
| FR-10 | policy, action-agent | 004 | — | QS-03 |
| FR-11 | action-agent, gateway | 005 | Command | `tests/integration/test_ttl.py` |
| FR-12 | panel backend | 004 | Command | `tests/e2e/test_approval_flow.py` |
| FR-13 | panel | 015 | Observer | NFR-13 kullanıcı testi |
| FR-14 | persistence `audit_log` | 014 | — | `tests/integration/test_audit_chain.py` |
| FR-15 | engine `config/` | 011 | — | `tests/integration/test_policy_reload.py` |
| FR-16 | policy `zone_rules` | 010 | — | `tests/e2e/test_internal_zone_alert.py` |
| FR-17 | engine `registry/` | 009 | — | `tests/integration/test_sensor_offline.py` |
| FR-18 | attack-sim replay | 006 | — | Demo adım 7 |
| FR-19 | `authlog_parser.py` | 013, 017 | Adapter | QS-03 |
| NFR-01 | tüm hat | 002, 003, 008 | — | QS-01 |
| NFR-02 | RabbitMQ, engine | 002, 012 | — | QS-02 |
| NFR-04 | sensor-agent, registry | 009, 013 | Publish-Subscribe | QS-04 |
| NFR-05 | adaptör factory | 006 | Adapter, Factory | QS-05 |
| NFR-06 | engine, registry, config | 011, 012, 013 | — | QS-06 |
| NFR-07 | enrich | 006 | Circuit Breaker | QS-07 |
| NFR-08 | persistence, logging | 014 | — | QS-08 |
| NFR-09 | registry, RabbitMQ yetkileri | 009 | — | QS-09 |
| NFR-10 | puanlama | 017 | Strategy | QS-10 |
| NFR-11 | sensor-agent `masking.py` | — | — | QS-11 |
| NFR-12 | RabbitMQ, engine | 003, 012, 016 | — | QS-12 |

---

## 29. Test Stratejisi

| Seviye | Kapsam | Araçlar | Ne zaman çalışır | Hedef |
|---|---|---|---|---|
| Birim | Saf mantık: puanlama, politika, parser'lar, normalizer, devre kesici (sahte saatle), hız sınırlayıcı, maskeleme | pytest | Her commit / PR | Çekirdek modüllerde ≥ %70 kapsam |
| Sözleşme | Şemalar: her parser çıktısı ve her yayınlanan mesaj `shared/json_schema/` ile doğrulanır; altın dosyalar (gerçek Cowrie log örnekleri → beklenen `RawEvent`) | pytest, jsonschema | Her PR | Tüm parser'lar ve mesaj türleri |
| Entegrasyon | Motor + gerçek RabbitMQ/Redis/PostgreSQL; dış API'ler mock | pytest, testcontainers veya compose | `main`'e birleştirmede | Ana akışlar |
| Uçtan uca | Tüm sistem + `attack-sim` senaryoları | docker compose, bash | Haftalık ve demo öncesi | Tüm kalite senaryoları (Bölüm 26) |
| Güvenlik | Sahte sensör, spoofing, itibar zehirlemesi, yetkisiz panel erişimi, açık metin şifre araması | pytest | `main`'e birleştirmede | QS-09, QS-10, QS-11, T-01…T-12 |
| Yük | `load_gen.py` | Python | Hafta 11 | QS-12 |

Kurallar:
- Testler **internete çıkmaz**; dış API'ler `respx` ile mock'lanır.
- Zamana bağlı mantık (TTL, devre kesici, pencereler) enjekte edilebilir saat (`Clock` arayüzü) ile test edilir; `sleep` kullanılmaz.
- Her hata düzeltmesi, hatayı yeniden üreten bir testle gelir.
- Fixture'lar `tests/fixtures/` altında; gerçek API anahtarı içeren fixture yasaktır.

---

## 30. Geliştirme Süreci

### 30.1 Git Akışı

- Ana dal `main` her zaman çalışır durumda.
- Kısa ömürlü dallar: `feat/<alan>-<kısa-açıklama>`, `fix/...`, `docs/...`, `adr/ADR-0XX-...`.
- Commit mesajları: Conventional Commits (`feat(engine): add virustotal adapter`).
- Her PR en az bir başka üye tarafından incelenir. `shared/`, `policy/` ve `docs/adr/` değişiklikleri `CODEOWNERS` ile takım liderinin onayını gerektirir.
- PR açıklaması ilgili gereksinim (`FR-xx`/`NFR-xx`) ve varsa ADR numarasını içerir.

### 30.2 Bitti Tanımı (Definition of Done)

- [ ] Kod ilgili gereksinimi karşılıyor ve izlenebilirlik matrisi güncel
- [ ] Birim ve gerekiyorsa sözleşme/entegrasyon testleri yazıldı ve geçiyor
- [ ] `ruff`, `black --check`, `mypy` temiz
- [ ] Yeni konfigürasyon varsa Bölüm 17 güncellendi
- [ ] Yeni hata durumu varsa Bölüm 21 güncellendi
- [ ] Mimari etkisi varsa ADR yazıldı / güncellendi
- [ ] UML diyagramları etkilendiyse güncellendi
- [ ] Sır taraması temiz

### 30.3 Makefile Hedefleri

| Komut | İş |
|---|---|
| `make up` / `make down` | Tüm sistemi başlat / durdur |
| `make logs SERVICE=engine-a` | Log takibi |
| `make test` | Birim + sözleşme testleri |
| `make test-all` | Entegrasyon + güvenlik dahil |
| `make lint` | ruff, black, mypy |
| `make sensor-add NAME= TYPE= ZONE=` | Sensör kimlik bilgisi üret |
| `make sensor-revoke NAME=` | Kimlik bilgisini iptal et |
| `make engine-rollout` | Motoru kademeli güncelle (Bölüm 18.3) |
| `make policy-reload` | `config.reload` mesajı yayınla |
| `make attack SCENARIO=bruteforce` | Saldırı senaryosu çalıştır |
| `make quality` | Tüm kalite senaryolarını ölç, `docs/quality/`'ye yaz |
| `make demo` | Demo ortamını sıfırla ve hazırla |
| `make audit-verify` | Denetim kaydı hash zincirini doğrula |

### 30.4 CI (`.github/workflows/ci.yml`)

Her PR: lint → tip kontrolü → birim → sözleşme → gitleaks. `main`'e birleştirmede ek olarak: entegrasyon ve güvenlik testleri.

---

## 31. Demo Senaryosu (yaklaşık 12 dakika)

| Süre | Adım | Gösterilen | Kanıtlanan |
|---|---|---|---|
| 00:00 | Açılış | Tek cümlelik problem tanımı | — |
| 01:00 | Mimari | C4 konteyner diyagramı, olay akışı | Bölüm 7 |
| 02:00 | Sistem sağlığı | 4 sensör `ACTIVE`, iki motor örneği, kuyruklar boş | — |
| 02:30 | Brute-force | Saldırgan SSH honeypot'a saldırır; skor yükselir, önce `PENDING_APPROVAL`, ikinci ve üçüncü sensöre dokununca `AUTO_BLOCK`; ekranda tespit→engel süresi | QS-01, FR-09 |
| 04:30 | Gerekçe | Engeli açıp skor kırılımı, politika sürümü, olay zaman çizelgesi | QS-08 |
| 05:30 | Analist onayı | Orta skorlu IP'nin panelden onaylanması | UC-03 |
| 06:00 | Beyaz liste | Beyaz listedeki IP'den saldırı → kaydedilir, engellenmez | QS-03 |
| 06:45 | Dış servis çökmesi | Mock API 500 döndürür; devre kesici `OPEN`, hat devam eder | QS-07 |
| 07:30 | Replay modu | Gerçek AbuseIPDB sorgusu ile genel IP zenginleştirmesi | FR-18 |
| 08:15 | Kesintisiz evrim | Saldırı sürerken yeni sensör türü ayağa kalkar → karantina → onay; `policy.yaml` güncellenir; `make engine-rollout`; olay sayacı kayıpsız | QS-06 |
| 10:15 | İç ağ | İçerideki saldırgan iç honeypot'a dokunur → `ALERT`, engelleme yok ve nedeni | FR-16, ADR-010 |
| 11:00 | TTL | Kısa TTL'li engelin otomatik kalkması | FR-11 |
| 11:30 | Kapanış | Üç temel takas ve bilinen sınırlar | Bölüm 27 |

**Hazırlık:** `make demo` ile temiz ortam; TTL demo için 60 sn'ye ayarlı bir politika sürümü; replay IP listesi önceden önbelleğe alınmamış olmalı.
**B planı:** Tüm demo önceden ekran kaydı olarak hazırlanır; canlı ortam sorun çıkarırsa kayda geçilir.

---

## 32. Alternatif Çözümlerle Karşılaştırma

Bu proje ticari veya açık kaynak ürünlerle rekabet etmeyi değil, mimari kararları gerekçelendirmeyi amaçlar. Yine de değerlendirilen alternatifler ve farklar:

| Çözüm | Yaklaşım | Benzerlik | Bu projenin farkı |
|---|---|---|---|
| Fail2ban | Tek sunucuda log kalıplarına göre yerel engelleme | Log tabanlı otomatik engelleme | Dağıtık sensörler, merkezi skor, dış itibar, kademeli ve açıklanabilir karar |
| CrowdSec | Log analizi + topluluk tabanlı engel listesi + engelleyici bileşenler | Otomatik engelleme, istihbarat paylaşımı | Birincil sinyal honeypot (yanlış pozitif düşük), bölgeye duyarlı politika, analist onay kademesi |
| T-Pot | Çoklu honeypot platformu ve görselleştirme | Honeypot tabanlı veri toplama | Otomatik karar ve engelleme hattı |
| Ticari aldatma (deception) ürünleri (ör. Thinkst Canary) | İç ağa yerleştirilen tuzaklar, alarm odaklı | İç ağ honeypot'u ile tespit | Açık mimari, dış itibar zenginleştirmesi, sınırda otomatik engelleme |
| SIEM + SOAR (ör. Wazuh, ticari SIEM'ler) | Genel amaçlı log toplama ve otomasyon senaryoları | Otomatik müdahale | Dar ve odaklı kapsam; yüksek güvenilirlikli tek sinyal türü; hafif kurulum |

Bu tablo ADR-001 ve ADR-004'ün "değerlendirilen alternatifler" bölümlerine de kaynak olarak kullanılır.

---

## 33. Ekip Rolleri (4 kişilik öneri)

| Rol | Kod sorumluluğu | Belge sorumluluğu | ADR'ler | Diyagramlar |
|---|---|---|---|---|
| **1. Mimar / Takım lideri** | Motor iskeleti, puanlama, karar, `config/` canlı yükleme, `shared/` şemaları | Gereksinimler, ATAM, izlenebilirlik matrisi, paydaşlar | 001, 004, 008, 010, 011, 017 | Sınıf, aktivite, gösterge durum diyagramı, C4 |
| **2. Altyapı ve sensörler** | Docker ağları, gateway/ipset, honeypot'lar, sensor-agent (parser, tampon, heartbeat), registry, kademeli güncelleme | Topoloji, evrim, kapasite | 002, 003, 009, 012, 013, 016 | Dağıtım, bileşen, sensör durum diyagramı |
| **3. Zenginleştirme, veri ve güvenlik** | Adaptörler, önbellek, hız sınırlayıcı, devre kesici, PostgreSQL şeması, denetim zinciri, aksiyon ajanı, maskeleme | STRIDE, veri koruma, hata modları | 005, 006, 007, 014 | Sekans (zenginleştirme ve engelleme) |
| **4. Panel, gözlemlenebilirlik, test ve demo** | Panel backend/frontend, WebSocket, metrikler, `attack-sim`, yük testi, kalite ölçümleri | Kullanım durumları, test stratejisi, demo senaryosu | 015 | Kullanım durumu, sekans (analist onayı) |

Kurallar: Her üye kendi alanının ADR ve UML'ini yazar; lider tutarlılığı denetler. Her üye en az bir başka üyenin alanında PR incelemesi yapar (bilgi yayılımı, "otobüs faktörü").

**3 kişilik ekipte:** 4. rolün panel kısmı 1. role, test/demo kısmı 3. role bölünür. **5 kişilik ekipte:** 5. üye güvenlik testleri, `auth_log` sensörü ve kalite ölçümlerini üstlenir.

---

## 34. AI Ajanları İçin Kurallar

Bu kurallar hem insan geliştiriciler hem AI kodlama ajanları için bağlayıcıdır.

1. **Kapsam:** `tehdit-istihbarat-agi-proje-plani.md` içindeki "Kapsam Dışındakiler" listesinde olan hiçbir özelliği ekleme (antivirüs, malware analizi, genel trafik/anomali analizi, iç ağ izolasyonu). Emin değilsen ekleme, sor.
2. **Şemalar kutsaldır:** `shared/threatnet_shared/schemas.py` dışında veri modeli tanımlama. Şema değişikliği = ADR + `schema_version` artışı.
3. **Desenlere uy:** Yeni istihbarat kaynağı → yeni `ThreatIntelAdapter`. Yeni puanlama → yeni `ScoringStrategy`. Yeni güvenlik duvarı → yeni `FirewallAdapter`. Mevcut hat adımlarının içine özel durum (if-else) gömme.
4. **Sırlar:** API anahtarlarını asla koda, teste, log'a veya commit'e yazma. Yalnızca ortam değişkenleri (`ABUSEIPDB_API_KEY`, `VT_API_KEY`).
5. **Özel IP'ler dışarı gitmez:** `ip_class != "public"` olan hiçbir IP dış API'ye gönderilmez.
6. **Hat asla bloklanmaz:** Dış çağrılar timeout'lu (3 sn), devre kesicili ve hız sınırlıdır. Bir sağlayıcının hatası olayın kaybına veya hattın durmasına yol açmaz.
7. **İdempotans:** Her tüketici aynı mesajı iki kez alabileceğini varsayar.
8. **İzlenebilirlik:** Her karar `breakdown` ile, her aksiyon `actor` ile kaydedilir. `audit_log`'a UPDATE/DELETE yazma.
9. **Konfigürasyon:** Eşikler, ağırlıklar, TTL'ler `policy.yaml`'da. Kodda sihirli sayı yok.
10. **Test:** Her yeni adaptör/strateji/filtre için birim testi. Dış API'ler testlerde mock'lanır; testler internete çıkmaz.
11. **Kod stili:** Python 3.12, type hint zorunlu, `ruff` + `black`, async I/O (`aio-pika`, `redis.asyncio`, `httpx`).
12. **Lab dışı yok:** Saldırı simülasyon script'leri yalnızca `attacker_net` içindeki hedeflere yöneltilir. Gerçek internetteki hiçbir sisteme tarama/saldırı kodu yazma.
13. **Mimari karar gerekiyorsa:** Kodu yazmadan önce `docs/adr/` altına taslak ADR aç ve ekibe bildir.
14. **Bölge ve sensör durumu kayıttan gelir:** `sensor_zone` ve `sensor_status` her zaman sensör kaydından (registry) okunur; olayın içindeki beyana asla güvenilmez.
15. **Açık metin şifre yok:** Şifre alanı yalnızca `password_masked`, `password_hmac`, `password_length` olarak taşınır. Log'lara, testlere ve fixture'lara gerçek şifre yazılmaz.
16. **Hata durumları Bölüm 21'e göre:** Tabloda olmayan bir hata durumu keşfedersen önce tabloya ekle, sonra kodla.
17. **Loglar JSON ve korelasyonlu:** `shared` içindeki logger kullanılır; `event_id` / `decision_id` / `command_id` bağlamı her log satırında bulunur. `print` yasak.
18. **Kod canlı yüklenmez:** Dinamik modül yükleme, `eval`/`exec` veya çalışma zamanında eklenti indirme yok. Davranış değişikliği = `policy.yaml`; kod değişikliği = kademeli güncelleme.
19. **Şema değişikliği yalnızca eklemeli:** Alan silme, yeniden adlandırma veya anlam değiştirme yok (Bölüm 18.2).
20. **İzlenebilirlik matrisi:** Yeni gereksinim veya test eklendiğinde Bölüm 28 güncellenir.
21. **Bitti tanımı:** Bölüm 30.2'deki kontrol listesi tamamlanmadan iş bitmiş sayılmaz.

---

## 35. ADR Şablonu ve Listesi

`docs/adr/ADR-00X-kisa-baslik.md`

```markdown
# ADR-00X: <Karar başlığı>

- **Durum:** Önerildi | Kabul edildi | Yerini aldı: ADR-00Y
- **Tarih:** YYYY-AA-GG
- **Karar sahibi:** <isim>

## Bağlam
Hangi problem, hangi kalite özelliği baskısı, hangi kısıt?

## Değerlendirilen Alternatifler
1. <Alternatif A> — artıları / eksileri
2. <Alternatif B> — artıları / eksileri

## Karar
Ne seçildi ve tek cümlelik gerekçe.

## Sonuçlar
- Olumlu: ...
- Olumsuz / kabul edilen takas: ...
- Etkilenen kalite özellikleri: ...
- Kararın yeniden değerlendirileceği koşul: ...
```
### 35.1 ADR Listesi

| No | Karar | Değerlendirilen alternatifler | Sahibi |
|---|---|---|---|
| ADR-001 | Dağıtık sensör + merkezi analiz topolojisi | Tamamen P2P ağ, her düğümde yerel analiz | Rol 1 |
| ADR-002 | Olay güdümlü asenkron iletişim | Senkron REST çağrıları | Rol 2 |
| ADR-003 | Mesaj aracısı olarak RabbitMQ | Kafka, MQTT | Rol 2 |
| ADR-004 | Üç kademeli karar politikası (otomatik / onaylı / izleme) | Tamamen otomatik, tamamen manuel | Rol 1 |
| ADR-005 | Süreli (TTL) ve artan engelleme, `ipset` timeout ile | Kalıcı engelleme, uygulama tarafında zamanlayıcı | Rol 3 |
| ADR-006 | Katmanlı zenginleştirme, önbellek, hız sınırlayıcı, devre kesici | Her olayda tüm kaynakları doğrudan sorgulama | Rol 3 |
| ADR-007 | STIX 2.1 uyumlu gösterge dışa aktarımı, iç olay şeması özel | Her yerde tam STIX, tamamen özel format | Rol 3 |
| ADR-008 | Modüler monolit analiz motoru | Her hat adımı için ayrı mikroservis | Rol 1 |
| ADR-009 | Sensörlerin kendini kaydetmesi ve karantinada başlaması | Otomatik güven, tamamen manuel ve statik kayıt | Rol 2 |
| ADR-010 | Aksiyonun sensör bölgesine göre belirlenmesi (`internal` → `ALERT`) | Tek politika, iç ağ tespitinde de sınır engeli | Rol 1 |
| ADR-011 | Politika canlı yüklenir, kod kademeli güncellenir | Dinamik eklenti yükleme, her değişiklikte yeniden başlatma | Rol 1 |
| ADR-012 | Durumsuz motor, iki örnek, rakip tüketiciler | Tek örnek, bellekte durum | Rol 2 |
| ADR-013 | Normalizasyonun sınırda (sensör ajanında) yapılması | Merkezde normalizasyon | Rol 2 |
| ADR-014 | Denetim kaydı: yalnızca INSERT yetkisi + hash zinciri | Sıradan tablo, harici WORM depolama | Rol 3 |
| ADR-015 | Panel frontend teknolojisi | React, HTMX | Rol 4 |
| ADR-016 | Kuyruk uzunluk sınırı + `reject-publish` + ajan tamponu | Sınırsız kuyruk, `drop-head` | Rol 2 |
| ADR-017 | Kaynağa göre güven katsayısı (`source_confidence`) | Tüm sensörlere eşit ağırlık, ikincil sensörü ayrı hatta işleme | Rol 1 |

---

## 36. Açık Kararlar (ekip olarak netleştirilecek)

- [ ] Frontend: React mı, HTMX mi? (ADR-015)
- [ ] Gateway yönlendirmesi mi, `DOCKER-USER` zinciri mi? (ilk hafta denenip karara bağlanacak)
- [ ] Eşik değerleri (80/50) laboratuvar testleri sonrası ayarlanacak mı? Ayarlanırsa ADR-004 güncellenir.
- [ ] Replay demo modu için kullanılacak kamuya açık kötü IP listesinin kaynağı.
- [ ] Onay zaman aşımı süresi (şu an 4 saat) ve zaman aşımında `MONITORING` yerine otomatik engele yükseltme yapılıp yapılmayacağı.
- [ ] Kuyruk uzunluk sınırı ve ajan tampon boyutu (ADR-016) yük testine göre kesinleştirilecek.
- [ ] Saklama süreleri (Bölüm 20.3) ders kapsamında yeterli mi, yoksa sadeleştirilecek mi?
- [ ] Prometheus zorunlu mu, yoksa yalnızca panelin sağlık ekranı mı yeterli?
- [ ] İç ağ honeypot'u için Cowrie mi, farklı bir servis (ör. sahte SMB) mi?
