<p align="center">
  <img src="assets/logo.jpg" alt="SprayHawk logo" width="640">
</p>

# 🦅 SprayHawk — Active Directory Çok Modlu Saldırı Aracı

[🇬🇧 English](README.md) | [🇦🇿 Azərbaycanca](README.az.md)

Active Directory ortamları için üç farklı modda çalışan saldırı aracı: Password Spray, klasik Brute Force ve Hydra entegrasyonu, canlı terminal arayüzü ile.

![Python](https://img.shields.io/badge/python-3.10+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## ⚠️ Yasal Kullanım Bildirimi

Bu araç **YALNIZCA** aşağıdaki durumlarda kullanılmak üzere tasarlanmıştır:
- Yazılı izniniz olan pentest çalışmaları
- CTF / lab ortamları (HackTheBox, TryHackMe vb.)
- Kendi laboratuvar/test ağınız

İzinsiz sistemlere karşı kullanım **yasa dışıdır**. Yazar, bu aracın kötüye kullanılmasından sorumlu değildir.

## ✨ Özellikler

- 🎯 **3 saldırı modu:**
  - `--ps` Password Spray — çok kullanıcı, 1-2 şifre (lockout-safe)
  - `--bf` Klasik Brute Force — 1 kullanıcı, tam wordlist, otomatik lockout koruması
  - `--hbf` Hydra Brute Force — sistem hydra aracını sarmalar, geniş protokol desteği
- 🔀 **İki protokol desteği** — SMB (445) ve LDAP
- 🌍 **Çok dilli arayüz** — İngilizce / Azerbaycanca / Türkçe (`--lang en|az|tr`)
- 📊 **Canlı terminal arayüzü** — gerçek zamanlı istatistik, ilerleme çubuğu, bulgu paneli (`rich` kütüphanesi)
- 🔒 **Akıllı durum tespiti** — "yanlış şifre" ile "hesap kilitli/devre dışı"nı ayırt eder
- 📡 **Canlı ping/gecikme göstergesi** — DC'ye olan ping renkli ikonla gösterilir, saldırı sırasında güncellenir
- 🧭 **Tespit Olasılığı Endeksi (Detection Probability Index)** — delay/jitter/hız/hata oranından hesaplanan 0-100% sezgisel gösterge, saldırının ne kadar "gürültülü" olduğunu görsel olarak gösterir. Bu yalnızca görsel/eğitim amaçlı bir göstergedir — gerçek WAF/SIEM entegrasyonu yoktur
- ⚡ **Glitch banner girişi** — program başlarken kısa siberpunk tarzı "flicker" animasyonu (`--no-glitch` ile kapatılabilir)
- 🕸️ **Koyu temalı HTML Cyber Report** — saldırı sonuçlarını kart tabanlı, şık bir HTML raporu olarak dışa aktarma (`--html-report report.html`)
- 👥 **Çok kullanıcılı Brute Force (`-MU`)** — tam şifre listesini listedeki HER kullanıcıya karşı dener, her kullanıcı için ayrı lockout takibi yapar, biri kilitlense bile tamamen durmaz, sonraki kullanıcıya geçer (ÇOK YÜKSEK risk — mutlaka `--lockout-threshold` ile birlikte kullanın)
- 🛡️ **AD Lockout Policy Kontrolü (`--check-policy`)** — saldırıdan önce DC'nin lockout politikasını (`crackmapexec`/`rpcclient` ile) sorgular, yalnızca bilgilendirme amaçlıdır, saldırıyı asla engellemez
- 📤 **Sonuç dışa aktarımı** — CSV ve JSON formatında

## 📦 Kurulum

```bash
git clone https://github.com/SynoiX777/sprayhawk.git
cd sprayhawk
python3 -m venv .venv && source .venv/bin/activate
pip install .
```

Hydra modu için ayrıca kurulum:
```bash
sudo apt install hydra
```

## 🚀 Kullanım

```bash
# Password Spray (SMB)
python3 sprayhawk.py --ps --smb -d corp.local -U users.txt -p "Summer2026!" --dc 10.10.10.10

# Klasik Brute Force (1 kullanıcı, lockout threshold ile korumalı)
python3 sprayhawk.py --bf --smb -d corp.local -u admin -P rockyou.txt --dc 10.10.10.10 --lockout-threshold 5

# Hydra Brute Force
python3 sprayhawk.py --hbf -d corp.local -U users.txt -P passwords.txt --dc 10.10.10.10 --service smb

# Türkçe arayüz, HTML rapor ve glitch girişi olmadan
python3 sprayhawk.py --ps --smb -d corp.local -U users.txt -p "Summer2026!" --dc 10.10.10.10 \
  --lang tr --html-report report.html --no-glitch

# Cok kullanicili brute force, once policy kontrolu ile
python3 sprayhawk.py --bf --smb -d corp.local -MU users.txt -P passwords.txt --dc 10.10.10.10 \
  --lockout-threshold 5 --check-policy
```

## 🔧 Parametreler

| Parametre | Açıklama |
|---|---|
| `--ps` / `--bf` / `--hbf` | Saldırı modu seçimi |
| `-d, --domain` | Domain adı |
| `--dc` | Domain Controller IP adresi |
| `-U, --userlist` | Kullanıcı adları dosyası |
| `-u, --username` | Tek hedef kullanıcı (--bf için) |
| `-MU, --multiuser` | Çok kullanıcılı brute force: tam şifre listesi bu dosyadaki HER kullanıcıya karşı (ÇOK YÜKSEK risk) |
| `-P, --passwordlist` | Şifre listesi dosyası |
| `-p, --password` | Tek şifre |
| `--smb` / `--ldap` | Protokol seçimi |
| `--delay` / `--jitter` | Denemeler arası gecikme |
| `--lockout-threshold` | AD lockout threshold (--bf için) |
| `-o, --output` | Sonuçları dosyaya yaz (.csv/.json) |
| `--html-report` | Koyu temalı HTML Cyber Report dışa aktarımı |
| `--lang` | Arayüz dili: `en`, `az`, `tr` (varsayılan: `en`) |
| `--no-glitch` | Glitch banner giriş animasyonunu kapatır |
| `--check-policy` | Saldırıdan önce DC'nin lockout politikasını sorgular (yalnızca bilgilendirme) |

## 🧠 Password Spray, Brute Force'tan Nasıl Farklıdır?

Password spraying, **çok kullanıcı + az şifre** mantığıyla çalışır — her hesaba yalnızca 1-2 deneme yapılır, bu da lockout riskini minimuma indirir. Brute-force ise tek bir hesaba karşı çok sayıda şifre dener, genellikle hızla kilitlenmeye neden olur.

## 📄 Lisans

MIT License
