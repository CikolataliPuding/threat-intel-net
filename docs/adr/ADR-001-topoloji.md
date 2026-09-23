# ADR-001: Dağıtık sensör + merkezi analiz topolojisi

- **Durum:** Önerildi
- **Tarih:** 2026-09-22
- **Karar sahibi:** Takım lideri (Rol 1)
- **İlgili gereksinimler:** FR-01, FR-08, NFR-02, NFR-04

## Bağlam
Sensörler ağın farklı bölgelerine dağıtılmalı, ancak bir IP'nin skoru tüm sensörlerden
gelen olaylara birlikte bakılarak hesaplanmalıdır (yayılım bileşeni, Bölüm 13.3).

## Değerlendirilen Alternatifler
1. **Tamamen P2P ağ** — dayanıklı, tek hata noktası yok; ancak tutarlı skor üretmek ve
   çakışan kararları uzlaştırmak karmaşık, ders süresi için yüksek risk.
2. **Her düğümde yerel analiz** — basit ve hızlı; ancak yayılım bileşeni hesaplanamaz,
   sensörler arası korelasyon kaybolur.
3. **Dağıtık sensör + merkezi analiz** — korelasyon mümkün, geliştirme sade; merkez tek
   hata noktası olur.

## Karar
3. seçenek: sensörler dağıtık, analiz merkezi.

## Sonuçlar
- Olumlu: Sensörler arası korelasyon, tutarlı ve açıklanabilir skor, sade geliştirme.
- Kabul edilen takas: Merkez tek hata noktasıdır. Risk iki yolla azaltıldı: kalıcı kuyruk
  (motor kapalıyken olay kaybı yok, NFR-02) ve durumsuz motorun iki örneği (ADR-012).
- Etkilenen kalite özellikleri: Doğruluk (+), erişilebilirlik (−, azaltıldı), basitlik (+).
- Yeniden değerlendirme koşulu: Sensör sayısı onlarca kuruma yayılırsa (MSSP senaryosu).
