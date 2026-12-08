# Hetzner Abuse IP Blocker

ابزار مسدودسازی خروجی IPهای گزارش‌شده با `ipset` و `iptables`؛ با به‌روزرسانی
atomic، محافظت از شبکه‌های داخلی و امکان بازیابی دسترسی.

## اجرا

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Salarvand-Education/Hetzner-Abuse/main/Abuse.sh)
```

اجرای اسکریپت به دسترسی root نیاز دارد. روی سیستم‌های Debian/Ubuntu، در صورت
nبودن ابزارها، `ipset`، `iptables`، `curl`، `flock` و `iproute2` نصب می‌شوند.

## فهرست‌ها

- `Ips-lite.txt`: فهرست شروع کوچک (۲۵۶ رنج) برای استقرار مرحله‌ای؛ حفاظت کامل
  نیست.
- `Ips.txt`: فهرست پیش‌فرض `safe`؛ رنج‌های non-global و multicast از آن حذف
  شده‌اند.
- `Ips-full.txt`: کامل‌ترین فهرست برای پروفایل `full` (فعلاً همان `Ips.txt`)؛
  با `build-lists.sh` از منبع خام ساخته می‌شود.

حتی در پروفایل `full` نیز اسکریپت رنج‌های private/non-global، پیشوندهای بسیار
گسترده، شبکه local، gateway، DNS و SSH client فعلی را مسدود نمی‌کند.

## قابلیت‌های ایمنی

- به‌جای `ipset flush`، ابتدا یک ipset موقت ساخته و سپس با `ipset swap` جایگزین
  می‌شود؛ بنابراین نه لحظه‌ای همه قوانین خالی می‌شوند و نه رنج‌های حذف‌شده از
  upstream در سیستم می‌مانند.
- فقط اتصال‌های **NEW خروجی** مسدود می‌شوند. پاسخ ترافیک ورودی established به
  SSH یا داشبورد drop نمی‌شود؛ این مورد علت اصلی lockout در نسخه قبلی بود.
- رنج‌های `10/8`، `172.16/12`، `192.168/16`، `100.64/10`، link-local و
  multicast و همچنین آدرس/شبکه local، default gateway، DNS و IP فعلی SSH
  admin در allowlist قرار می‌گیرند.
- استثناها در `exclude.list` ذخیره می‌شوند و با update خودکار حذف نمی‌شوند.
- برای حذف یک IP از دل یک رنج مسدود، از گزینه **Add exception** استفاده کنید؛
  لازم نیست کل ipset را flush کنید.
- **IPv6** هم مسدود می‌شود (`AS_Blocker6` / `AS_Allow6` + `ip6tables`) وقتی
  سیستم IPv6 داشته باشد؛ رنج‌های local/gateway/DNS/SSH هم در allowlist شش قرار
  می‌گیرند. با `AS_ABUSE_ENABLE_IPV6=1` یا `=0` می‌توان اجباری خاموش/روشن کرد.
- اگر `ip_forward` روشن باشد، همان قوانین روی زنجیره **FORWARD** هم نصب می‌شوند
  (override با `AS_ABUSE_ENABLE_FORWARD=1|0`).
- دانلود لیست با **ETag/If-Modified-Since** کش می‌شود؛ اگر upstream تغییری
  نداشته باشد، عملیات صفر می‌شود.
- update خودکار هر **۶ ساعت** اجرا می‌شود (قبلاً هر ۱۰ دقیقه بود) و اگر لیست
  تغییر نکرده باشد کاری انجام نمی‌دهد.

## منو

1. اعمال فهرست (`lite`، `safe` یا `full`)
2. فعال‌سازی update خودکار هر ۱۰ دقیقه
3. نمایش وضعیت و استثناها
4. حذف IP/رنج از مسدودسازی (افزودن استثنا)
5. حذف استثنای کاربر
6. غیرفعال‌سازی مسدودسازی و بازگرداندن دسترسی
7. فعال‌سازی دوباره
8. حذف کامل ابزار، ipsetها، قوانین و cron

## خط فرمان

```bash
# Apply a profile
sudo bash Abuse.sh --apply --profile safe --non-interactive
sudo bash Abuse.sh --apply --profile lite --non-interactive

# Exceptions (single IP /32 is added automatically)
sudo bash Abuse.sh --add-exception 1.2.3.4
sudo bash Abuse.sh --add-exception 1.2.3.0/24
sudo bash Abuse.sh --remove-exception 1.2.3.4

# Emergency recovery
sudo bash Abuse.sh --disable --yes

# Status / boot restore / uninstall
sudo bash Abuse.sh --status
sudo bash Abuse.sh --restore
sudo bash Abuse.sh --uninstall --yes
```

## ساخت لیست‌ها و تست

لیست‌ها با `build-lists.sh` از هر منبع متنی/URL ساخته می‌شوند؛ همان فیلترهای
زمان اجرای `Abuse.sh` (IPv4 معتبر، فقط رنج‌های global) روی آن‌ها اجرا، بعد
یکتا و مرتب می‌شوند:

```bash
# ساخت مجدد سه لیست از یک منبع خام
./build-lists.sh raw-abuse-list.txt
# یا از URL
./build-lists.sh https://example.com/raw.txt

# فقط بررسی سازگاری لیست‌های committed (بدون تغییر)
./build-lists.sh --check
```

`Ips.txt` و `Ips-full.txt` یکی هستند (فیلتر غیر-global در زمان اجرا هم انجام
می‌شود) و `Ips-lite.txt` ۲۵۶ ورودی اول است. تست‌ها بدون root:

```bash
bash tests/abuse_test.sh
```

CI (`.github/workflows/ci.yml`) روی هر push همین تست‌ها، `--check` و
ShellCheck را اجرا می‌کند.

## مسیرها و عیب‌یابی

- تنظیمات و استثناها: `/etc/Salarvand/Hetzner_Abuse/`
- لاگ update خودکار: `/var/log/salarvand-hetzner-abuse.log`
- لاگ APT: `/var/log/salarvand-apt-update.log`
- cron: `/etc/cron.d/salarvand-hetzner-abuse`
- سرویس بازیابی پس از reboot: `salarvand-hetzner-abuse.service`

در نسخه جدید خروجی `apt-get update` مخفی نمی‌شود. اگر APT شکست بخورد، خطا
نمایش داده می‌شود، یک تلاش با `Acquire::ForceIPv4=true` انجام می‌شود و لاگ کامل
در مسیر بالا ذخیره خواهد شد. در صورت ادامه مشکل، همین لاگ علت DNS/IPv6/APT
source را مشخص می‌کند.

## بازیابی اضطراری بدون منو

اگر دسترسی قطع شد، از کنسول provider استفاده کنید:

```bash
sudo bash Abuse.sh --disable --yes
# یا، اگر اسکریپت در دسترس نیست:
sudo ipset flush AS_Blocker
sudo iptables -D OUTPUT -m set --match-set AS_Blocker dst -j DROP 2>/dev/null || true
```

گزینه `--disable` فلگ disabled هم می‌سازد تا cron ظرف ۱۰ دقیقه مسدودسازی را
برنگرداند. برای فعال‌سازی دوباره از منو گزینه ۷ یا دستور
`sudo bash Abuse.sh --apply` استفاده کنید.