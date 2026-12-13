# DiyetAsist – Diyetisyen Danışan Takip Programı

[Türkçe](#türkçe) | [English](#english)

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Tkinter](https://img.shields.io/badge/Tkinter-GUI-blue)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)

![Ana sayfa](docs/ekran-goruntuleri/02-ana-sayfa.png)

| | |
|---|---|
| ![Giriş](docs/ekran-goruntuleri/01-giris.png) Giriş ekranı | ![Danışanlar](docs/ekran-goruntuleri/03-danisanlar.png) Danışan listesi |

---

## Türkçe

### Hakkında
Diyetisyenlerin danışanlarını, randevularını, diyet programlarını ve ödemelerini tek yerden yönetmesi için geliştirilmiş bir masaüstü uygulamasıdır.

### Özellikler
- **Giriş ve kayıt:** Kullanıcı hesabı, şifreler tuzlu PBKDF2 özeti olarak saklanır, "Beni hatırla" seçeneği
- **Ana sayfa:** Planlanan, gelen ve bekleyen danışan sayıları, hızlı işlem kartları
- **Danışan işlemleri:** Yeni kayıt, devam eden danışanlar, tüm danışanlar, danışan profili, ön tanı, tanı, medikal bilgi ve anamnez, başlangıç ve hedef kilo
- **Diyet programları:** Kahvaltı, ara öğün, öğle ve akşam yemeği için öğün ve kalori planı, yazıcıdan çıktı alma
- **Şablonlar:** Sık kullanılan diyet planlarını şablon olarak kaydetme
- **Randevu ve günlük çizelge:** Günlük danışan listesi, CSV olarak dışa aktarma
- **Muhasebe:** Ödeme kaydı, tarih aralığına göre filtreleme, hesap özeti, CSV olarak dışa aktarma
- **Sistem ayarları:** Dil, sistem adı, varsayılan diyetisyen ve oturum süresi
- **İşlem günlüğü:** Önemli işlemler `audit_log` tablosuna kaydedilir

### Kullanılan teknolojiler
- **Python 3**
- **Tkinter** (masaüstü arayüz)
- **SQLite** (veritabanı)
- **Pillow** (görseller)

### Veritabanı
Program ilk açıldığında `diet_database.db` dosyasını ve tabloları kendisi oluşturur.

| Tablo | İçerik |
|---|---|
| `users` | Kullanıcı adı, e-posta, şifre özeti |
| `danisanlar` | Danışan bilgileri, tanı, kilo bilgileri, durum |
| `randevular` | Danışan randevuları |
| `diyet_programlari` | Öğün öğün diyet programları ve kaloriler |
| `diyet_sablonlari` | Hazır diyet şablonları |
| `odemeler`, `muhasebe` | Ödeme ve muhasebe kayıtları |
| `gunluk_cizelge` | Günlük danışan çizelgesi |
| `audit_log` | İşlem günlüğü |

> `diet_database.db` ve `remember.json` dosyaları `.gitignore` ile GitHub'a yüklenmez. Gerçek danışan verisini depoya eklemeyin.

### Kurulum
```bash
pip install -r requirements.txt
python uygulama.py
```
İlk açılışta **Kayıt Ol** ile bir hesap oluşturup giriş yapın.

### Kendinize uyarlama
- **Sistem adı ve diyetisyen:** Program içinden **Sistem Ayarları** bölümünden değiştirilebilir. Ayarlar `settings.json` dosyasında tutulur.
- **Danışan alanları:** `danisanlar` tablosuna sütun ekleyip yeni danışan formuna (`show_client_operations`) karşılık gelen alanı ekleyin.
- **Diyet şablonları:** Programdaki **Şablonlar** bölümünden kendi hazır planlarınızı ekleyin.
- **Renkler:** Arayüz renkleri `#f0f2f5`, `#2c3e50`, `#3498db` gibi kodlarla tanımlıdır.

---

## English

### About
A desktop application for dietitians to manage clients, appointments, diet programs and payments in one place.

### Features
- Login and registration (passwords stored as salted PBKDF2 hashes), "remember me"
- Dashboard with planned, arrived and waiting client counts
- Client records with diagnosis, medical history and start and target weight
- Meal-by-meal diet programs with calories, printing
- Diet templates
- Daily schedule and appointments, CSV export
- Payments and accounting with date filters and CSV export
- Settings: language, system name, default dietitian, session time
- Audit log

### Tech stack
Python 3, Tkinter, SQLite and Pillow.

### Database
On first launch the app creates `diet_database.db` with tables for users, clients, appointments, diet programs, templates, payments, daily schedule and audit log. The database and `remember.json` are excluded from Git.

### Getting started
```bash
pip install -r requirements.txt
python uygulama.py
```
Create an account with **Kayıt Ol** (Sign up) on first launch.

### Customizing
- Change the system name and default dietitian from **Sistem Ayarları** (Settings); they are stored in `settings.json`.
- Add columns to the `danisanlar` table and matching inputs to the client form.
- Add your own diet templates from the **Şablonlar** (Templates) page.

---

**Geliştirici / Developer:** Mert Can Tırık

Tüm hakları saklıdır. Bu depo portföy amacıyla paylaşılmıştır. / All rights reserved. Shared for portfolio purposes.
