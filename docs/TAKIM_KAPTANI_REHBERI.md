# Takım Kaptanı Rehberi — Dağıtık ve Otonom Tehdit İstihbarat Ağı

> Bu belge sana özel. Diğer belgeler projeyi anlatır; bu belge **senin ne yapacağını** anlatır.
> İlgili belgeler: `tehdit-istihbarat-agi-proje-plani.md` (kapsam ve zaman), `PROJECT_SPEC.md` (teknik tasarım, Bölüm 33 ekip rolleri).

---

## 1. Senin İşin Ne, Ne Değil

**Senin işin:**
- Projenin **bütünlüğünü** korumak: parçalar birbirine uyuyor mu, kapsam kayıyor mu?
- Kararların **kayda geçmesini** sağlamak (ADR). Bu dersin notunun büyük kısmı burada.
- Tıkanmaları erken görmek ve açmak.
- Herkesin savunmada **kendi alanını anlatabilecek** durumda olmasını sağlamak.
- Ortak sözleşmelerin (`shared/` şemaları, `policy.yaml`) sahipliği.

**Senin işin değil:**
- Kodun çoğunu tek başına yazmak. Bu en sık yapılan kaptan hatasıdır: sen hızlısın diye işleri üstlenirsin, arkadaşların projeyi öğrenemez, savunmada soru sorulduğunda susarlar ve not düşer.
- Her kararı tek başına vermek. Teknik kararı sahibi verir, sen tutarlılığı denetlersin.
- Herkesin yerine düşünmek. Sorunu çözmek yerine soruyu sor: "Bunu neden böyle yaptın, alternatifi neydi?"

**Kendi kod alanın** (Bölüm 33, Rol 1): motor iskeleti, puanlama, karar motoru, `shared/` şemaları, konfigürasyon yükleme. Toplam efordaki payın diğerlerinden fazla olmamalı.

---

## 2. İlk Hafta: Somut Adımlar

| Sıra | İş | Süre |
|---|---|---|
| 1 | Kapsam belgesini ve spesifikasyonu ekiple birlikte baştan sona okuyun (toplantıda, sesli) | 90 dk |
| 2 | Rolleri dağıtın; herkes kendi seçimini söylesin, sen çakışmaları çöz | 20 dk |
| 3 | `PROJECT_SPEC.md` Bölüm 36'daki 9 açık kararı kapatın; kapanmayanlara tarih koyun | 45 dk |
| 4 | Depoyu kur: iskelet klasörler, `shared/schemas.py`, `Makefile`, CI, `AGENTS.md` | Sen, 1 gün |
| 5 | Herkes kendi alanında "merhaba dünya" seviyesinde bir şey çalıştırsın (honeypot ayağa kalksın, boş panel açılsın) | Hafta sonu |
| 6 | İletişim kanalı + görev panosu (GitHub Projects veya Trello) kur, tüm işleri karta böl | 1 saat |
| 7 | Hoca ile 15 dakikalık bir teyit görüşmesi al: kapsam ve teslimat beklentisi doğru mu? | — |

**4. maddeyi mutlaka sen yap.** Ortak şemalar ve iskelet ilk günlerde hazır olmazsa herkes kendi formatını uydurur ve iki hafta sonra birleştirme kâbusu yaşarsınız.

---

## 3. Toplantı Ritmi

| Ne | Ne sıklıkla | Süre | İçerik |
|---|---|---|---|
| Kısa senkron | Haftada 2 (ör. Pzt/Prş) | 15 dk | Herkes: ne yaptım, ne yapacağım, neyde tıkandım |
| Haftalık ilerleme | Haftada 1 | 45–60 dk | Demo (çalışan bir şey göster), plana göre durum, riskler |
| Karar toplantısı | Gerektiğinde | 30 dk | Yalnızca ADR gerektiren konular |
| Entegrasyon günü | 2 haftada 1 | 2–3 saat | Herkesin parçası birlikte çalışıyor mu? |

**Kurallar:**
- 15 dakikalık toplantı 15 dakika sürer. Detaya girilecekse "bunu ikiniz sonra konuşun" de.
- Her toplantının çıktısı üç şeydir: kararlar, kime ne iş, ne zaman. Bunları kanala yaz.
- Kimse hazırlıksız gelmesin: "ne yaptım" sorusuna cevap yoksa neden yoksa onu konuş.

---

## 4. Karar Verme ve ADR Süreci

1. **Karar gerektiren bir konu doğduğunda** (iki alternatif varsa ve seçim mimariyi etkiliyorsa) kartı `adr/` etiketiyle aç.
2. Kararın sahibi (Bölüm 35'teki ADR listesinde yazıyor) taslağı yazar: bağlam, en az iki alternatif, artı/eksi.
3. 30 dakikalık toplantıda tartışılır. **Tartışma alternatifler üzerinedir, kişiler üzerinde değil.**
4. Anlaşma olmazsa karar senindir. Ama gerekçeyi yaz ve karşı görüşü ADR'nin "Sonuçlar" kısmına "kabul edilen takas" olarak koy. Bu, hem ekip içi huzuru korur hem de savunmada işine yarar.
5. Karar `docs/adr/` altına girer ve PR ile birleşir.

**Altın kural:** "Neden böyle yaptık?" sorusuna cevabın "bilmiyorum, öyle olmuş" olduğu hiçbir şey kalmasın. Bu dersin tamamı bu sorunun etrafında dönüyor.

---

## 5. Kod ve Kalite Kontrolü

- `shared/`, `policy/`, `docs/adr/` üzerinde `CODEOWNERS` ile senin onayın zorunlu. Diğer alanlarda inceleme yapmak zorunda değilsin ama iki haftada bir her alandan bir PR oku; ekip neyi nasıl yazıyor gör.
- İnceleme yaparken önce **sözleşmeye** bak: şemaya uyuyor mu, desene uyuyor mu, konfigürasyon koda mı gömülmüş? Değişken adı tartışması en sona.
- Yorumlarını soru olarak yaz: "Burada devre kesici olmadan dış çağrı yapılıyor, bilerek mi?" Bu, "yanlış yapmışsın"dan daha iyi çalışır.
- Haftada bir `make test` ve `make lint` çıktısını kontrol et. CI kırıksa kimse yeni iş almasın.

---

## 6. Ekip Arkadaşlarına Nasıl Davranmalısın

**Temel tutum:** Kaptan, en çok bilen değil, **en çok sorumluluk alan** kişidir. Otoriteni unvandan değil, hazırlıklı gelmenden ve sözünü tutmandan alırsın.

- **Herkesin bir sahiplik alanı olsun.** İnsanlar sahip oldukları işe özen gösterir. "Bu senin alanın, kararı sen ver, ben destekleyeyim" cümlesi çok işe yarar.
- **Övgü açıkta, eleştiri baş başa.** Grup kanalında kimseyi düzeltme; özelden yaz.
- **Kredi dağıt.** Sunumda her bölümü onu yapan anlatsın. Hocaya "bunu arkadaşım yaptı" demek senin notunu düşürmez, ekibi güçlendirir.
- **Kötü haberi erken iste.** "Yetişmiyorsa bana bugün söyle, birlikte çözelim; iki gün sonra söylersen çözemeyiz" diye baştan konuş. Tıkanmayı saklamak en büyük risk.
- **Mikro yönetme.** Nasıl yapacağını değil, ne zaman biteceğini ve neye bağlı olduğunu konuş.
- **Herkesin öğrenme hızı farklı.** Zayıf gördüğün arkadaşına iş vermemek kolaycılıktır; ona daha küçük ama gerçek bir parça ver ve bir eşle çalıştır.

### Zor durumlar ve ne yapmalı

| Durum | Yaklaşım |
|---|---|
| Biri işini teslim etmiyor | Önce özelden sor: tıkandı mı, anlamadı mı, vakti mi yok? Nedeni öğrenmeden çözüm arama. Sonra işi küçült ve ara teslim koy. |
| Sürekli tekrarlıyorsa | Konuyu ekip önünde değil, kişiyle net konuş: "Bu iş sende ve X tarihinde teslim edilmezse şu parça yetişmez." Yine olmazsa görevi böl ve hocaya durumu **abartmadan** bildir. |
| İki kişi teknik konuda anlaşamıyor | Zaman kutusu koy (20 dk). Bitmezse ADR'ye dönüştür, karar sende. |
| Biri her şeyi kendi yapmak istiyor | Ona en zor parçayı ver ama "bir başkasına anlatma" sorumluluğu da ekle. |
| Ekip toplantıya gelmiyor | Toplantı sayısını azalt, ama kalanları kutsal yap. Verimsiz toplantı devamsızlığı üretir. |
| Kapsam büyütmek isteyen "şunu da ekleyelim" fikirleri | Standart cevap: "Güzel fikir, `docs/backlog.md`'ye yazıyorum; çekirdek akış bitince bakarız." Reddetme, ertele. |

---

## 7. AI Ajanlarıyla Çalışan Bir Ekibi Yönetmek

Bu projede herkes AI ajanı kullanacak. Riskler farklı:

- **Herkese `AGENTS.md`'yi kullandır.** Ajanlar ortak kuralları okumazsa herkesin kodu farklı desenle çıkar.
- **Kimse anlamadığı kodu birleştirmesin.** PR kuralın şu olsun: "Bu satırı neden böyle yazdın?" sorusuna cevap veremeyen PR birleşmez. Savunmada hoca aynı soruyu soracak.
- **Ajan üretimi ADR olmaz.** Karar gerekçesi ekibin kendi tartışmasından çıkmalı; ajan yalnızca yazım desteği.
- **Şema ve politika dosyalarını ajanlara serbest bırakma.** Bunlar senin onayından geçsin, yoksa herkesin ajanı şemayı "iyileştirir".
- **Testler ajanla yazılabilir ama gözden geçirilmeli.** Ajanlar bazen kodu değil, kendi varsayımını test eder.

---

## 8. Haftalık Kontrol Listen

Her hafta sonunda 10 dakikanı ayır ve şunları sor:

- [ ] Bu hafta çalışan (demo edilebilir) ne eklendi?
- [ ] Bu hafta hangi ADR'ler yazıldı veya güncellendi?
- [ ] İzlenebilirlik matrisi (Bölüm 28) güncel mi?
- [ ] Kimse iki haftadır aynı işte takılı mı?
- [ ] Plandaki hafta hedefine göre neredeyiz, sapma varsa neyi keseceğiz?
- [ ] Risk listesinde değişen bir şey var mı?
- [ ] Teslim edilecek belgelerden hangisi hâlâ boş?

---

## 9. Zaman Planına Göre Senin Odağın

| Hafta | Senin ana işin | Dikkat |
|---|---|---|
| 1–2 | Depo iskeleti, şemalar, roller, açık kararların kapatılması | Kimse kod yazmadan önce sözleşmeler hazır olsun |
| 3–4 | Mimari tasarım, ilk ADR'ler, C4 ve bileşen diyagramları | Diyagramları sona bırakma; tasarım sırasında çiz |
| 5 | Detaylı tasarım, kalan ADR'ler, puanlama ve karar motoru | Puanlama formülünü erken sabitle, yoksa panel ve test yazılamaz |
| 6–7 | Entegrasyon: sensör → kuyruk → motor uçtan uca çalışsın | **Bu haftalar kritik.** Uçtan uca akış 7. hafta sonunda çalışmıyorsa kapsamı kes |
| 8–9 | Zenginleştirme ve karar motorunun tamamlanması | Dış API kotası ve mock verisi hazır mı? |
| 10 | Panel, aksiyon, opsiyonel genişletmeler | Opsiyonel işler ancak çekirdek bittiyse |
| 11 | Kalite senaryolarının ölçümü, ATAM, eksik belgeler | Ölçüm sonuçlarını dürüst raporla; hedefi tutmayan senaryo da bir bulgudur |
| 12 | Rapor, sunum, demo provası | En az iki kez tam prova; yedek video çek |

**Kesme kararı (hafta 7 ve 10):** Yetişmeyeceği belliyse `auth_log` sensörü, Prometheus, ikinci motor örneği ve replay modu sırayla kesilir. Çekirdek akış (sensör → skor → engel → panel) asla kesilmez.

---

## 10. Savunmaya Hazırlık

- Her üye kendi alanı için **üç soruya** hazırlıklı olsun: Bu parça ne yapıyor? Neden böyle tasarlandı? Alternatifi neydi, neden elendi?
- Sana gelecek sorular genelde bütün hakkındadır: neden bu mimari stil, hangi kalite özelliklerini önceliklendirdiniz, en büyük takasınız neydi, neyi farklı yapardınız.
- **"Neyi farklı yapardık?"** sorusuna hazır bir cevabın olsun. Olgunluk göstergesidir ve genelde sorulur.
- Bilmediğin bir şey sorulursa uydurma: "Onu ölçmedik, şu yöntemle ölçülebilirdi" de. Dürüstlük, yanlış cevaptan çok daha iyi puan alır.
- Sunumda ilk 60 saniye problem, sonraki 2 dakika mimari, gerisi demo ve takaslar. Kod satırı gösterme.

---

## 11. Sık Yapılan Kaptan Hataları

1. Bütün kodu kendisi yazar, ekip öğrenmez, savunmada dağılır.
2. Belgeleri son iki haftaya bırakır; ADR'ler geriye dönük uydurulur ve bu belli olur.
3. Entegrasyonu sona bırakır; parçalar tek tek çalışır, birlikte çalışmaz.
4. Kapsamı büyütür ("ML de ekleyelim"), hiçbiri bitmez.
5. Sorunları kişiselleştirir; ekipte küskünlük büyür.
6. Riskleri raporda saklar. Hoca zaten görür; bilinçli olarak raporlanan sınırlılık artı puan, gizlenen eksik ise eksi puandır.

---

## 12. Kullanabileceğin Kısa Mesaj Kalıpları

**Haftalık toplantı çağrısı:**
> Yarın 19:00'da 45 dk. Herkes kendi alanında çalışan bir şey göstersin (küçük olsun, önemli değil). Tıkandığın bir şey varsa bugünden yaz ki gündeme alayım.

**Gecikme üzerine (özelden):**
> Selam, X parçası bu hafta için planlıydı, durumu nasıl? Tıkandığın bir nokta varsa birlikte bakalım ya da işi küçültelim. Hangisi daha iyi olur sence?

**Kapsam büyütme isteğine:**
> Fikir güzel, backlog'a ekledim. Çekirdek akış bitmeden buna girmeyelim; 10. haftada zaman kalırsa ilk bunu yaparız.

**Karar kapatma:**
> Bu konuda iki alternatifi de dinledik. X ile gidiyoruz çünkü <gerekçe>. Y'nin avantajını ADR'ye "kabul edilen takas" olarak yazıyorum. İtirazı olan bugün yazsın, yarın ADR kapanıyor.

---

## 13. Tek Cümlelik Özet

İyi bir kaptan, ekibin en iyi geliştiricisi değil; **herkesin ne yaptığını bildiği, her kararın neden alındığının yazılı olduğu ve kötü haberin erken duyulduğu** bir ortam kuran kişidir.
