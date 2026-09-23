# Dağıtık ve Otonom Tehdit İstihbarat Ağı

## İçindekiler

- [BÖLÜM A — Proje Kapsamı](#bölüm-a--proje-kapsamı)
  - [1. Projenin Amacı ve Temel Problem](#1-projenin-amacı-ve-temel-problem)
  - [2. Kapsam Dahilindekiler](#2-kapsam-dahilindekiler)
  - [3. Kapsam Dışındakiler](#3-kapsam-dışındakiler)
  - [4. Hedef Kitle](#4-hedef-kitle)
  - [5. Varsayımlar ve Kısıtlar](#5-varsayımlar-ve-kısıtlar)
  - [6. Başarı Ölçütleri (Kalite Senaryoları)](#6-başarı-ölçütleri-kalite-senaryoları)
- [BÖLÜM B — Proje Planı](#bölüm-b--proje-planı)
  - [1. Mimari Genel Bakış](#1-mimari-genel-bakış)
  - [2. Tasarım Desenleri](#2-tasarım-desenleri)
  - [3. Mimari Karar Kayıtları (ADR Listesi)](#3-mimari-karar-kayıtları-adr-listesi)
  - [4. Kabul Edilen Temel Takaslar](#4-kabul-edilen-temel-takaslar)
  - [5. UML ve Görünüm Modeli](#5-uml-ve-görünüm-modeli)
  - [6. Prototip Kapsamı ve Demo Senaryosu](#6-prototip-kapsamı-ve-demo-senaryosu)
  - [7. Zaman Planı (12 Hafta)](#7-zaman-planı-12-hafta)
  - [8. Riskler ve Önlemler](#8-riskler-ve-önlemler)
  - [9. Teslimatlar](#9-teslimatlar)

---

## BÖLÜM A — Proje Kapsamı

### 1. Projenin Amacı ve Temel Problem

Günümüzde otomatik tarayıcılar ve botnetler, ağları dakikalar içinde tarayıp zafiyet sömürüsü deneyebilmektedir. Buna karşın geleneksel güvenlik altyapılarında (imza tabanlı IDS/IPS, statik güvenlik duvarı kuralları) yeni bir tehdit kaynağının tespit edilip engellenmesi çoğunlukla bir analistin alarmı incelemesine bağlıdır. Mesai dışı saatlerde bu süre saatlere uzayabilir ve saldırgan bu aralıkta keşif ve sömürü aşamalarını tamamlayabilir.

Bu projenin amacı, ağın farklı noktalarına yerleştirilen sahte servisler (honeypot) aracılığıyla saldırganları ilk temas anında tespit etmek, elde edilen veriyi dış tehdit istihbaratı kaynaklarıyla zenginleştirerek bir güven skoru üretmek ve bu skora bağlı olarak otomatik ya da analist onaylı engelleme aksiyonu almaktır.

Honeypot'lar meşru kullanıcıların erişmesi beklenmeyen servisler olduğundan, bunlara yapılan her etkileşim yüksek olasılıkla kötü niyetli kabul edilir; bu da yanlış pozitif oranını klasik anomali tespitine göre düşük tutar. Sistem, tespit ile müdahale arasındaki süreyi saniyeler mertebesine indirmeyi hedefler.

### 2. Kapsam Dahilindekiler

- **Dağıtık sensör katmanı:** Ağın farklı bölümlerine yerleştirilmiş, düşük kaynak tüketen honeypot sensörleri (SSH, HTTP gibi) kaynak IP, zaman, hedef port, kullanılan kimlik bilgileri ve komutlar gibi etkileşim verilerini toplar.
- **Asenkron olay iletimi:** Sensörler topladıkları olayları bir mesaj aracısı (message broker) üzerinden merkezi analiz motoruna iletir. Analiz motoru geçici olarak erişilemez olsa bile olaylar kaybolmaz.
- **Zenginleştirme:** Tespit edilen IP adresleri dış tehdit istihbaratı kaynaklarında (AbuseIPDB, VirusTotal) sorgulanır. Sonuçlar API kotalarını korumak için önbelleğe alınır.
- **Güven skoru ve karar:** Her kaynak IP için honeypot etkileşiminin şiddeti, dış itibar verisi ve kaç farklı sensör tarafından görüldüğü birleştirilerek 0–100 arası bir skor hesaplanır.
- **Kademeli otonom müdahale:** Skor yüksek eşiğin üzerindeyse IP sınır güvenlik duvarında süreli (TTL) olarak otomatik engellenir; orta aralıktaysa analist onayına sunulur; düşükse yalnızca izlenir. Beyaz listedeki adresler hiçbir durumda engellenmez.
- **Analist paneli:** Canlı olay akışı, aktif engellemeler, bekleyen onaylar ve manuel engelleme/kaldırma işlemleri sunulur. Tüm otomatik ve manuel aksiyonlar denetim kaydına (audit log) yazılır.

### 3. Kapsam Dışındakiler

- Sistem bir antivirüs veya EDR çözümü değildir; uç noktalardaki zararlı yazılımları tespit etmez ve temizlemez.
- Zararlı yazılım tersine mühendisliği yapmaz; honeypot'a yüklenen dosyaların yalnızca hash değerlerini kaydeder.
- Gerçek üretim trafiğini izlemez ve anomali tespiti yapmaz; yalnızca honeypot'lara yönelen etkileşimleri analiz eder.
- Uygulamalardaki zafiyetleri yamamaz; yalnızca bu zafiyetleri arayan tarama ve sömürü girişimlerinin kaynağını tespit edip engeller.
- İç ağdaki makinelerin izolasyonu (NAC, mikro-segmentasyon) bu sürümün kapsamında değildir; aksiyonlar sınır güvenlik duvarı ile sınırlıdır. İç ağ izolasyonu gelecek çalışma olarak önerilmektedir.

### 4. Hedef Kitle

- **Veri merkezleri ve internete açık altyapılar:** Sürekli port taraması ve kaba kuvvet (brute-force) denemelerine maruz kalan ağlar.
- **Güvenlik Operasyon Merkezleri (SOC):** Alarm yorgunluğunu (alert fatigue) azaltmak ve düşük riskli, yüksek hacimli tehditlerin triyajını otomatikleştirmek isteyen ekipler.
- **Orta ölçekli kurumlar:** 7/24 analist kadrosu bulunmayan ancak mesai dışı saatlerde de temel koruma isteyen organizasyonlar.

### 5. Varsayımlar ve Kısıtlar

- Prototipte gerçek bir kurumsal güvenlik duvarı yerine Linux `iptables` ile simüle edilmiş bir sınır geçidi kullanılacaktır.
- Dış istihbarat API'lerinin ücretsiz sürümleri kullanılacağı için istek kotası sınırlıdır; bu nedenle önbellekleme zorunludur.
- Saldırı trafiği, izole bir laboratuvar ortamında saldırı simülasyon araçlarıyla (ör. Nmap, Hydra) üretilecektir. Gerçek internete açık honeypot çalıştırılmayacaktır.
- Sistemin kendisinin (sensörler, analiz motoru) güvenli bir yönetim ağında çalıştığı varsayılır.

### 6. Başarı Ölçütleri (Kalite Senaryoları)

| Kalite Özelliği | Senaryo | Hedef |
|---|---|---|
| Performans | Bir sensörün olayı yakalamasından engelleme kuralının uygulanmasına kadar geçen süre | Ortalama < 10 sn |
| Hata toleransı | Analiz motoru 5 dakika kapalı kaldığında | Hiçbir olay kaybolmaz; motor açılınca kuyruk işlenir |
| Doğruluk | Beyaz listedeki bir adres honeypot'a temas ettiğinde | %0 otomatik engelleme |
| Ölçeklenebilirlik | Sensör sayısı 3'ten 10'a çıkarıldığında | Kod değişikliği gerekmeden sisteme katılım |
| Genişletilebilirlik | Yeni bir istihbarat kaynağı eklenmesi | Yalnızca yeni bir adaptör sınıfı yazılarak |
| İzlenebilirlik | Herhangi bir engelleme kararı | Hangi veriye ve skora dayandığı denetim kaydından geriye doğru izlenebilir |

---

## BÖLÜM B — Proje Planı

### 1. Mimari Genel Bakış

Sistem olay güdümlü (event-driven) bir mimariyle, dağıtık sensörler ve merkezi bir analiz hattı olarak tasarlanmıştır. Bileşenler şunlardır:

1. **Sensör düğümleri:** Cowrie (SSH honeypot) ve basit bir HTTP honeypot; her birinin yanında olayları standart formata çevirip yayınlayan hafif bir ajan.
2. **Mesaj aracısı:** RabbitMQ; `raw-events`, `enriched-events` ve `actions` kuyrukları.
3. **Analiz hattı:** Normalizasyon → Zenginleştirme → Puanlama → Karar adımlarından oluşan boru hattı.
4. **Zenginleştirme servisi:** Dış API adaptörleri ve Redis önbelleği.
5. **Politika/Karar motoru:** Eşik değerleri, beyaz liste, TTL kuralları.
6. **Aksiyon ajanı:** Güvenlik duvarına kural uygulayan/kaldıran bileşen.
7. **Veri deposu:** PostgreSQL (olaylar, kararlar, denetim kaydı).
8. **Analist paneli:** Web arayüzü, canlı güncellemeler için WebSocket.

```mermaid
flowchart LR
    subgraph Sensörler
        S1[SSH Honeypot 1]
        S2[SSH Honeypot 2]
        S3[HTTP Honeypot]
    end
    S1 --> MQ[(RabbitMQ)]
    S2 --> MQ
    S3 --> MQ
    MQ --> N[Normalizasyon]
    N --> E[Zenginleştirme]
    E <--> C[(Redis Önbellek)]
    E <--> API[Dış İstihbarat API'leri]
    E --> P[Puanlama]
    P --> D[Karar / Politika Motoru]
    D -->|Yüksek skor| A[Aksiyon Ajanı]
    D -->|Orta skor| UI[Analist Paneli]
    UI -->|Onay| A
    A --> FW[Sınır Güvenlik Duvarı]
    D --> DB[(PostgreSQL)]
    A --> DB
    DB --> UI
```

### 2. Tasarım Desenleri

| Desen | Kullanıldığı Yer | Gerekçe |
|---|---|---|
| Publish-Subscribe | Sensörler ↔ analiz motoru | Sensörlerin analiz motorundan bağımsız olması, gevşek bağlılık |
| Pipes and Filters | Analiz hattı | Her adımın bağımsız test edilip değiştirilebilmesi |
| Adapter | Dış istihbarat kaynakları, güvenlik duvarı | Farklı API'lerin ve firewall türlerinin tek arayüz arkasında toplanması |
| Strategy | Puanlama algoritması | Farklı skor formüllerinin çalışma zamanında değiştirilebilmesi |
| Cache-Aside | Zenginleştirme servisi | API kotasının korunması |
| Circuit Breaker | Dış API çağrıları | Dış servis çöktüğünde hattın tıkanmaması |
| Command | Engelleme aksiyonları | Aksiyonların kaydedilmesi, geri alınabilmesi (unblock) |
| Observer | Panel güncellemeleri | Yeni olayların arayüze anlık yansıması |

### 3. Mimari Karar Kayıtları (ADR Listesi)

Her ADR; **Bağlam**, **Değerlendirilen Alternatifler**, **Karar** ve **Sonuçlar** başlıklarıyla yazılacaktır.

| No | Karar | Değerlendirilen Alternatifler |
|---|---|---|
| ADR-001 | Dağıtık sensör + merkezi analiz topolojisi | Tamamen P2P ağ, her düğümde yerel analiz |
| ADR-002 | Olay güdümlü asenkron iletişim | Senkron REST çağrıları |
| ADR-003 | Mesaj aracısı olarak RabbitMQ | Kafka, MQTT |
| ADR-004 | Üç kademeli karar politikası (otomatik / onaylı / izleme) | Tamamen otomatik, tamamen manuel |
| ADR-005 | Süreli (TTL) engelleme | Kalıcı engelleme |
| ADR-006 | Dış istihbarat için önbellek ve Circuit Breaker | Her olayda doğrudan sorgu |
| ADR-007 | Olay formatı olarak STIX 2.1 uyumlu şema | Özel JSON şeması |
| ADR-008 | Modüler monolit analiz motoru | Her hat adımı için ayrı mikroservis |

### 4. Kabul Edilen Temel Takaslar

- **Hız ve doğruluk:** Tamamen otomatik engelleme en hızlı yöntemdir ancak yanlış pozitif riski taşır. Üç kademeli politika ile orta skorlu durumlarda hızdan feragat edilerek doğruluk tercih edilmiştir.
- **Merkezi analiz ve dayanıklılık:** Merkezi analiz motoru tek hata noktası oluşturur; buna karşılık tutarlı skorlama ve basit geliştirme sağlar. Risk, mesaj kuyruğunun olayları kalıcı tutmasıyla azaltılmıştır.
- **RabbitMQ ve Kafka:** Kafka daha yüksek hacim ve olay tekrar oynatma (replay) sunar, ancak prototip ölçeğinde operasyonel karmaşıklığı gereksizdir. Yüksek hacim ihtiyacı doğarsa geçiş yolu ADR'de belirtilecektir.
- **Güncellik ve kota:** Önbellekteki itibar verisi birkaç saat eski olabilir; bu gecikme, API kotasının tükenmemesi karşılığında kabul edilmiştir.
- **Modüler monolit ve mikroservis:** Bağımsız ölçeklenme kaybedilmiş, küçük ekip için geliştirme ve dağıtım sadeliği kazanılmıştır.

### 5. UML ve Görünüm Modeli

Diyagramlar **4+1 Görünüm Modeli** çerçevesinde hazırlanacaktır.

- **Senaryo görünümü:** Kullanım durumu diyagramı (aktörler: Saldırgan, Sensör, Analist, Dış İstihbarat Servisi, Güvenlik Duvarı)
- **Mantıksal görünüm:** Sınıf diyagramı (`Event`, `ThreatIndicator`, `ScoringStrategy`, `ThreatIntelAdapter`, `FirewallAdapter`, `BlockCommand`, `Policy`)
- **Süreç görünümü:** Sekans diyagramı ("SSH brute-force denemesinden otomatik engellemeye" akışı) ve aktivite diyagramı (karar mantığı)
- **Durum diyagramı:** Bir tehdit göstergesinin yaşam döngüsü
- **Geliştirme görünümü:** Bileşen diyagramı
- **Fiziksel görünüm:** Dağıtım (deployment) diyagramı (Docker konteynerleri ve ağ bölümleri)

Tehdit göstergesi yaşam döngüsü taslağı:

```mermaid
stateDiagram-v2
    [*] --> Tespit
    Tespit --> Zenginleştirildi
    Zenginleştirildi --> Puanlandı
    Puanlandı --> Engellendi: Skor ≥ yüksek eşik
    Puanlandı --> OnayBekliyor: Orta skor
    Puanlandı --> İzleniyor: Düşük skor / beyaz liste
    OnayBekliyor --> Engellendi: Analist onayı
    OnayBekliyor --> İzleniyor: Analist reddi
    Engellendi --> SüresiDoldu: TTL bitti
    Engellendi --> İzleniyor: Manuel kaldırma
    SüresiDoldu --> [*]
```

### 6. Prototip Kapsamı ve Demo Senaryosu

Prototip, Docker Compose ile tek makinede çalışacaktır: 3 sensör (2 SSH, 1 HTTP), RabbitMQ, analiz motoru, Redis, PostgreSQL, `iptables` tabanlı sınır geçidi ve panel.

**Demo akışı:**

1. Saldırgan konteyneri SSH honeypot'a brute-force başlatır; olaylar panelde canlı görünür.
2. Aynı IP ikinci bir sensöre de temas eder, skor yükselir ve eşik aşılınca IP otomatik engellenir. Tespitten engellemeye geçen süre ekranda gösterilir.
3. Orta skorlu bir IP analist onay kuyruğuna düşer; analist panelden onaylar.
4. Beyaz listedeki bir IP honeypot'a temas eder; sistem kaydeder ancak engellemez.
5. Analiz motoru durdurulur, saldırı devam eder; motor yeniden başlatıldığında kuyruktaki olayların kayıpsız işlendiği gösterilir.
6. TTL süresi dolan engellemenin otomatik kaldırıldığı gösterilir.

### 7. Zaman Planı (12 Hafta)

| Hafta | Aşama | Çıktılar |
|---|---|---|
| 1–2 | Analiz ve gereksinimler | Kapsam belgesi, kalite senaryoları, kullanım durumu diyagramı |
| 3–4 | Mimari tasarım | Bileşen ve dağıtım diyagramları, ADR-001 ile ADR-004 |
| 5 | Detaylı tasarım | Sınıf, sekans ve durum diyagramları, kalan ADR'ler |
| 6–7 | Altyapı ve sensörler | Docker ortamı, honeypot'lar, ajanlar, mesaj kuyruğu |
| 8–9 | Analiz hattı | Normalizasyon, zenginleştirme, puanlama ve karar motoru |
| 10 | Aksiyon ve panel | Güvenlik duvarı adaptörü, analist paneli |
| 11 | Test ve değerlendirme | Kalite senaryolarının ölçülmesi, ATAM tarzı takas analizi |
| 12 | Raporlama ve sunum | Final raporu, demo, sunum |

### 8. Riskler ve Önlemler

| Risk | Etki | Önlem |
|---|---|---|
| Meşru bir IP'nin yanlışlıkla engellenmesi | Hizmet kesintisi | Beyaz liste, kademeli eşik, TTL, tek tıkla engel kaldırma |
| Dış API kotasının dolması | Zenginleştirme durur | Önbellek, Circuit Breaker, yalnızca yerel veriyle puanlamaya geri düşme |
| Saldırganın honeypot'u fark etmesi | Veri toplanamaz | Gerçekçi servis banner'ları; sınırlılık olarak raporlanacak |
| Honeypot'un ele geçirilip pivot noktası olarak kullanılması | Gerçek ağa sızma | Sensörlerin izole ağ bölümünde, dışa çıkışı kısıtlı çalışması |
| Kapsamın büyümesi | Gecikme | Kapsam dışı listesine sıkı bağlılık |

### 9. Teslimatlar

- Kapsam ve gereksinim belgesi
- Mimari tasarım belgesi (4+1 görünümleri)
- ADR seti
- Çalışan prototip ve kaynak kodu
- Kalite senaryosu test sonuçları
- Final raporu ve sunum
