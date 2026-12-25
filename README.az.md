<p align="center">
  <img src="assets/logo.jpg" alt="SprayHawk logo" width="640">
</p>

# 🦅 SprayHawk — Active Directory Multi-Rejimli Hücum Aləti

[🇬🇧 English](README.md) | [🇹🇷 Türkçe](README.tr.md)

Active Directory mühitləri üçün, üç fərqli rejimdə işləyən hücum aləti: Password Spray, klassik Brute Force və Hydra inteqrasiyası, canlı terminal UI ilə.

![Python](https://img.shields.io/badge/python-3.10+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## ⚠️ Qanuni İstifadə Bildirişi

Bu alət **YALNIZ** aşağıdakı hallarda istifadə üçün nəzərdə tutulub:
- Yazılı icazəniz olan pentest əlaqələndirmələri
- CTF / lab mühitləri (HackTheBox, TryHackMe və s.)
- Öz laboratoriya/test şəbəkəniz

İcazəsiz sistemlərə qarşı istifadə **qanunsuzdur**. Müəllif, bu alətin sui-istifadəsinə görə məsuliyyət daşımır.

## ✨ Xüsusiyyətlər

- 🎯 **3 hücum rejimi:**
  - `--ps` Password Spray — çoxlu istifadəçi, 1-2 parol (lockout-safe)
  - `--bf` Klassik Brute Force — 1 istifadəçi, tam wordlist, avtomatik lockout qorunması
  - `--hbf` Hydra Brute Force — sistem hydra alətini wrap edir, geniş protokol dəstəyi
- 🔀 **İki protokol dəstəyi** — SMB (445) və LDAP
- 🌍 **Çoxdilli interfeys** — İngiliscə / Azərbaycanca / Türkçe (`--lang en|az|tr`)
- 📊 **Canlı terminal UI** — real-vaxt statistika, progress bar, tapıntı paneli (`rich` kitabxanası)
- 🔒 **Ağıllı status ayırdı** — "yanlış parol" ilə "hesab kilidli/deaktiv"i ayırır
- 📡 **Canlı ping/latency göstəricisi** — DC-yə olan ping rəngli ikonla göstərilir, hücum zamanı yenilənir
- 🧭 **Askarlanma Ehtimalı İndeksi (Detection Probability Index)** — delay/jitter/sürət/xəta nisbətindən hesablanan 0-100% həvəskar göstərici, hücumun nə qədər "səs-küylü" olduğunu vizual göstərir. Bu, yalnız vizual/təhsil məqsədli göstəricidir — real WAF/SIEM inteqrasiyası yoxdur
- ⚡ **Glitch banner girişi** — proqram başlayanda qısa kiberpank-tərzi "flicker" animasiyası (`--no-glitch` ilə söndürülə bilər)
- 🕸️ **Qaranlıq temalı HTML Cyber Report** — hücumun nəticələrini kart-əsaslı, stilli HTML hesabat kimi ixrac etmək (`--html-report report.html`)
- 👥 **Cox-istifadəçi Brute Force (`-MU`)** — tam parol siyahısını siyahıdakı HƏR istifadəçiyə qarşı sınayır, hər user üçün ayrıca lockout izləyir, kiminsə kilidlənməsi hamısını dayandırmır, sadəcə növbəti istifadəçiyə keçir (ÇOX YÜKSƏK risk — mütləq `--lockout-threshold` ilə birgə istifadə et)
- 🛡️ **AD Lockout Policy Yoxlanışı (`--check-policy`)** — hücumdan əvvəl DC-nin lockout siyasətini (`crackmapexec`/`rpcclient` ilə) sorğulayır, yalnız informativdir, heç vaxt hücumu bloklamır
- 📤 **Nəticə ixracı** — CSV və JSON formatında

## 📦 Quraşdırma

```bash
git clone https://github.com/SynoiX777/sprayhawk.git
cd SprayHawk
python3 -m venv .venv && source .venv/bin/activate
pip install .
```

Hydra rejimi üçün əlavə olaraq:
```bash
sudo apt install hydra
```

## 🚀 İstifadə

```bash
# Password Spray (SMB)
python3 sprayhawk.py --ps --smb -d corp.local -U users.txt -p "Summer2026!" --dc 10.10.10.10

# Klassik Brute Force (1 istifadəçi, lockout threshold ilə qorunmuş)
python3 sprayhawk.py --bf --smb -d corp.local -u admin -P rockyou.txt --dc 10.10.10.10 --lockout-threshold 5

# Hydra Brute Force
python3 sprayhawk.py --hbf -d corp.local -U users.txt -P passwords.txt --dc 10.10.10.10 --service smb

# Azərbaycanca interfeys, HTML hesabat və glitch giriş olmadan
python3 sprayhawk.py --ps --smb -d corp.local -U users.txt -p "Summer2026!" --dc 10.10.10.10 \
  --lang az --html-report report.html --no-glitch

# Cox-istifadeci brute force, evvelce policy yoxlanisi ile
python3 sprayhawk.py --bf --smb -d corp.local -MU users.txt -P passwords.txt --dc 10.10.10.10 \
  --lockout-threshold 5 --check-policy
```

## 🔧 Parametrlər

| Parametr | Təsvir |
|---|---|
| `--ps` / `--bf` / `--hbf` | Hücum rejimi seçimi |
| `-d, --domain` | Domain adı |
| `--dc` | Domain Controller IP ünvanı |
| `-U, --userlist` | İstifadəçi adları faylı |
| `-u, --username` | Tək hədəf istifadəçi (--bf üçün) |
| `-MU, --multiuser` | Cox-istifadəçi brute force: tam parol siyahısı bu fayldakı HƏR user-ə qarşı (ÇOX YÜKSƏK risk) |
| `-P, --passwordlist` | Parol siyahısı faylı |
| `-p, --password` | Tək parol |
| `--smb` / `--ldap` | Protokol seçimi |
| `--delay` / `--jitter` | Cəhdlər arası gecikmə |
| `--lockout-threshold` | AD lockout threshold (--bf üçün) |
| `-o, --output` | Nəticə fayla yazma (.csv/.json) |
| `--html-report` | Qaranlıq temalı HTML Cyber Report ixracı |
| `--lang` | İnterfeys dili: `en`, `az`, `tr` (default: `en`) |
| `--no-glitch` | Glitch banner giriş animasiyasını söndürür |
| `--check-policy` | Hücumdan əvvəl DC-nin lockout siyasətini sorğulayır (yalnız informativdir) |

## 🧠 Niyə Password Spray, Brute Force-dan fərqlidir?

Password spraying, **çoxlu istifadəçi + az sayda parol** məntiqi ilə işləyir — hər hesab üçün cəmi 1-2 cəhd edilir, bu da lockout riskini minimuma endirir. Brute-force isə tək bir hesaba qarşı çoxlu parol sınayır, adətən sürətlə kilidlənməyə səbəb olur.

## 🆕 Qabaqcıl seçimlər

**Pass-the-Hash** — parol əvəzinə NTLM hash ilə spray (SMB, `--ps`):

```bash
sprayhawk --ps -d LAB.LOCAL --dc 10.10.10.10 -U users.txt \
    -H 31d6cfe0d16ae931b73c59d7e0c089c0 --smb
```

**Lockout-aware auto-pace** — SprayHawk domenin lockout siyasətinə əsasən raundlar
arasındakı təhlükəsiz gözləməni özü hesablayır, beləcə cəhdlər hədni keçmir:

```bash
sprayhawk --ps ... -U users.txt -P passes.txt --smb \
    --auto-pace --lockout-threshold 5 --observation-window 30
```

**Resume / state faylı** — uzun spray yarıda kəsilsə, gedişatı saxlayıb artıq
yoxlanmış cütləri ötürür:

```bash
sprayhawk --ps ... --state run1.json      # eyni əmri yenidən işlət, davam edir
```

**Kerberos istifadəçi enumerasiyası** — parolsuz və lockout riski olmadan keçərli
adları tap (AS-REP roastable hesabları da işarələyir):

```bash
sprayhawk --user-enum -d LAB.LOCAL --dc 10.10.10.10 -U users.txt
```

## 📄 Lisenziya

MIT License
