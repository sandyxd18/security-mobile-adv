# Panduan tim

Panduan ini untuk anggota tim yang baru mulai. Isinya cara menyiapkan komputer,
pembagian kerja, dan aturan supaya hasil kerja bertiga bisa digabung tanpa
saling merusak.

## 1. Gambaran sistem

```
push -> build -> sast -> dast -> normalize -> validate -> prioritize -> report/store
                          |          |            |             |             |
                       dast.json findings.json validated.json prioritized.json dashboard, PDF, e-mail
```

Setiap tahap membaca berkas JSON dari tahap sebelumnya dan menulis berkas baru
di folder `out/`. Jadi kita bisa mengerjakan satu tahap tanpa menunggu tahap
lain selesai, selama **format berkasnya tidak berubah** (lihat bagian 5).

## 2. Menyiapkan komputer

Yang diperlukan: Git, Python 3.12 atau 3.13, dan akun GitHub yang sudah diundang
ke repo ini. Pengguna Windows sebaiknya memakai WSL (Ubuntu), karena skripnya
ditulis untuk Linux.

```bash
git clone https://github.com/sandyxd18/security-mobile-adv.git
cd security-mobile-adv
git config user.name "Nama kamu"
git config user.email "email yang terdaftar di GitHub"
```

Cek bahwa semuanya jalan:

```bash
cd pipeline
python3 -m unittest discover -s tests
```

Hasil akhirnya harus `OK`. Beberapa tes dilewati kalau scikit-learn tidak
terpasang, dan itu normal.

### Mencoba tanpa lab

Data contoh untuk kelima aplikasi uji ada di `pipeline/labels/runs/`. Dari
folder `pipeline`:

```bash
mkdir -p out && cp labels/runs/androgoat.json out/findings.json
python3 -m mobsec --out out validate
python3 -m mobsec --out out prioritize --model mobsec.risk_model:score
python3 -m mobsec --out out report --app androgoat --package owasp.sat.agoat --db out/demo.db
python3 -m mobsec --out out store --app androgoat --package owasp.sat.agoat --db out/demo.db
```

Buka `out/summary.html` untuk melihat laporannya. Dua hal berikut normal:

- Status run tertulis `failed`, karena tahap build, SAST, dan DAST tidak dijalankan.
- Muncul peringatan `combined PDF unavailable`, karena PDF dibuat oleh aplikasi web.

### Menjalankan dashboard di komputer sendiri

Ini hanya perlu untuk yang mengerjakan dashboard. Dari folder utama repo:

```bash
./setup.sh
export MOBSF_PIPELINE_DB="$PWD/pipeline/out/demo.db"
poetry run python manage.py createsuperuser
poetry run python manage.py runserver 127.0.0.1:8000
```

Masuk dengan akun yang baru dibuat, lalu buka <http://127.0.0.1:8000/pipeline/>.
`setup.sh` juga membuat akun bawaan dengan sandi yang mudah ditebak, jadi jangan
membuka server ini ke jaringan lain.

### Lab lengkap

Jenkins, emulator, dan DAST berjalan di lab pada **satu komputer** (milik
pengelola repo), karena butuh VM 6 CPU dan emulator dengan 6 CPU lain. Anggota lain
tidak perlu memasangnya. Cara kerjanya:

1. Kamu menguji dengan tes unit dan data contoh.
2. Kamu membuka PR dan menulis "perlu uji lab" kalau perubahannya menyentuh DAST,
   validasi, Jenkinsfile, atau `infra/`.
3. Pengelola lab menjalankannya dan menulis hasilnya di PR.

Kalau tetap ingin memasang lab sendiri, ikuti [pipeline/README.md](../pipeline/README.md).

## 3. Pembagian kerja

Ini usulan, dan belum disepakati. Isi kolom nama setelah dibahas bersama.

| Bagian | Nama | Folder yang dipegang | Skenario | Pekerjaan berikutnya |
|---|---|---|---|---|
| A. Pipeline dan lab | | `pipeline/Jenkinsfile`, `pipeline/infra/`, `pipeline/scenarios/`, `mobsec/sast.py`, `mobsec/dast.py` | S-01, S-02, S-10 sampai S-15, S-17 | adaptor alat kedua untuk S-11 |
| B. Normalisasi dan validasi | | `mobsec/normalize.py`, `mobsec/cvss.py`, `mobsec/validate.py`, `mobsec/validator.py` | S-03, S-04, S-05 | skenario untuk jenis temuan yang masih `perlu_pemeriksaan_lanjutan`, misalnya service dan broadcast receiver |
| C. Peringkat risiko dan laporan | | `mobsec/prioritize.py`, `mobsec/risk_model.py`, `mobsec/retest.py`, `mobsec/report.py`, `mobsec/db.py`, `pipeline/labels/`, `mobsf/Pipeline/` | S-06, S-07, S-08, S-09, S-16 | label pakar, uji pengguna S-16 |

Folder `mobsec/` ada di dalam `pipeline/`. Kalau perlu mengubah berkas milik
bagian lain, bicarakan dulu dengan pemegangnya, lalu minta dia me-review PR-nya.

Kode mesin analisis (`mobsf/` selain `mobsf/Pipeline/`) hanya diubah kalau
memang perlu. Setiap perubahan di sana membuat pembaruan dari proyek asalnya
lebih sulit digabung.

## 4. Alur kerja Git

Jangan push langsung ke `master`. Semua perubahan lewat branch dan PR.

1. Ambil versi terbaru dan buat branch:

   ```bash
   git switch master
   git pull
   git switch -c feat/nama-singkat
   ```

   Awalan branch: `feat/` untuk fitur, `fix/` untuk perbaikan, `docs/` untuk dokumen.

2. Kerjakan satu hal per branch. Tulis tesnya bersama kodenya.

3. Jalankan tes dan lint:

   ```bash
   (cd pipeline && python3 -m unittest discover -s tests)
   python3 -m pip install tox   # sekali saja, di virtual environment
   tox -e lint
   ```

4. Commit dan push:

   ```bash
   git add <berkas yang diubah>
   git commit -m "Explain the change in one English sentence"
   git push -u origin feat/nama-singkat
   ```

5. Buka PR di GitHub. Periksa bahwa tujuannya
   `sandyxd18/security-mobile-adv`, branch `master`. GitHub sering memilih
   repo asal (upstream) sebagai tujuan, dan itu salah.

6. Minta satu anggota lain me-review. Setelah disetujui, gabungkan dan hapus branch-nya.

Kalau `master` berubah saat kamu masih bekerja:

```bash
git fetch origin
git merge origin/master
```

Kalau ada konflik di berkas milik bagian lain, selesaikan bersama pemegangnya.
Jangan pakai `git push --force` di branch yang dipakai bersama.

Kode, komentar, dan pesan commit ditulis dalam bahasa Inggris. Teks di dashboard
dan laporan ditulis dalam bahasa Indonesia.

## 5. Format yang harus sama

Bagian ini yang paling penting supaya pekerjaan kita cocok satu sama lain.

Setiap temuan adalah satu objek JSON. Kolom yang dipakai bersama:

| Kolom | Diisi oleh | Arti |
|---|---|---|
| `issue_key` | normalize | jenis temuan, misalnya `cleartext-traffic`; temuan dengan kunci sama digabung |
| `fingerprint` | normalize | identitas temuan, dipakai untuk label dan uji ulang |
| `source` | normalize | `sast`, `dast`, atau `sast+dast` |
| `title`, `description`, `severity`, `cwe`, `locations`, `evidence` | normalize | isi temuan |
| `cvss_vector`, `cvss_score` | normalize | CVSS v3.1 |
| `validation_status`, `validation_scenario`, `validation_notes` | validate | status, skenario, dan bukti |
| `priority_score`, `priority_rank` | prioritize | skor risiko dan peringkat |

Status validasi hanya boleh salah satu dari:

| Nilai | Dipakai kalau |
|---|---|
| `terkonfirmasi` | ada bukti dari aplikasi itu sendiri |
| `tidak_terkonfirmasi` | perangkat sendiri menolak, misalnya akses ditolak |
| `perlu_pemeriksaan_lanjutan` | tidak ada skenario, skenario gagal, atau tidak ada yang teramati |
| `belum_divalidasi` | tahap validasi tidak jalan |

Yang harus dibahas bertiga sebelum diubah:

- nama atau arti kolom di atas, dan nilai status;
- cara `issue_key` dan `fingerprint` dibuat, karena semua label menunjuk ke sana;
- tabel di `mobsec/db.py`, karena dashboard membacanya langsung;
- berkas di `labels/runs/`, karena itu data tetap untuk S-07.

### Menambah validator atau model

Keduanya dipasang lewat nama fungsi, tanpa mengubah tahap lain:

```bash
python3 -m mobsec --out out validate --validator paket.modul:fungsi
python3 -m mobsec --out out prioritize --model paket.modul:fungsi
```

Validator menerima daftar temuan dan mengembalikan daftar yang sama dengan
status terisi. Model menerima baris fitur dan mengembalikan satu skor per baris;
skor lebih tinggi berarti lebih mendesak.

## 6. Aturan data dan keamanan

- Jangan pernah memasukkan sandi, token, kunci API, atau data pribadi ke Git.
  Repo ini publik.
- Jangan memakai Allsafe dan OVAA untuk melatih atau menyetel model. Keduanya
  data uji S-07.
- Jangan mengubah label supaya angkanya lebih bagus. Kalau ada label yang
  salah, tulis alasannya di PR.
- Anggap isi APK, nama komponen, dan keluaran emulator sebagai masukan berbahaya.
  Periksa dulu sebelum dipakai di perintah shell, path, atau HTML.
- Aturan lengkapnya ada di [AGENTS.md](../AGENTS.md).

## 7. Checklist sebelum minta review

- [ ] Branch sudah memuat `master` terbaru
- [ ] Tes lulus dan `tox -e lint` bersih
- [ ] Ada tes untuk perilaku yang berubah
- [ ] Format di bagian 5 tidak berubah, atau sudah disepakati bertiga
- [ ] Dokumen ikut diperbarui
- [ ] PR menyebut skenario yang terkait (S-xx) dan apakah perlu uji lab
