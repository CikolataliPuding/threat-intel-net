# Dağıtık ve Otonom Tehdit İstihbarat Ağı

Honeypot sensörlerinden gelen olayları toplayan, dış tehdit istihbaratıyla zenginleştiren,
güven skoru üretip kademeli karar veren (otomatik / analist onaylı / izleme) ve sınır
güvenlik duvarında süreli engelleme uygulayan olay güdümlü bir sistem.

## Belgeler
| Belge | İçerik |
|---|---|
| `docs/tehdit-istihbarat-agi-proje-plani.md` | Kapsam, zaman planı, riskler |
| `docs/PROJECT_SPEC.md` | Teknik spesifikasyon — **tek doğruluk kaynağı** |
| `docs/TAKIM_KAPTANI_REHBERI.md` | Takım yönetimi |
| `AGENTS.md` | AI kodlama ajanları için kurallar |
| `docs/adr/` | Mimari karar kayıtları |

## Hızlı başlangıç
```bash
cp .env.example .env     # anahtarları doldur; .env asla commit edilmez
make install             # geliştirme bağımlılıkları
make test                # birim + sözleşme testleri
make up                  # tüm sistemi ayağa kaldır (bileşenler tamamlandıkça)
```

## Durum
İskelet. Kodda `TODO(spec: Bölüm X)` işaretleri, spesifikasyonun ilgili bölümüne göre doldurulacak yerleri gösterir.
Sahiplik dağılımı için `docs/PROJECT_SPEC.md` Bölüm 33.
