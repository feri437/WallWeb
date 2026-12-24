# WallWeb VPN — Privacy Policy

Last updated: 25 December 2026

WallWeb VPN (`app.wallweb.vpn`) is a free, open-source VPN client.
Source: https://github.com/feri437/WallWeb — License: AGPL-3.0.

## What we do not do

- No account, no sign-up, no subscription.
- No ads and no advertising or tracking SDKs.
- We do not sell personal data.
- Diagnostic logs stay on your device unless you choose to share them.

## Online counter (pseudonymous, not anonymous)

While the Home screen is visible, the app sends a small heartbeat about
every 60 seconds to our presence server
(`wallweb-presence.wallweb-presence-437.workers.dev`) so it can show how
many people are online. The heartbeat contains a hashed identifier that
changes every day. The server necessarily sees the source IP address of
that request (usually your real IP). This is pseudonymous, not anonymous,
and it cannot be turned off in the app. The server keeps only a short
rolling count window.

## VPN traffic and third parties

WallWeb connects through third-party routes you choose or that Auto
selects: Cloudflare WARP (MASQUE/WireGuard), public V2Ray configs,
VPN Gate volunteer servers, Tor, and BelNet (based on the BelNet app
and source). The operator of the route you use can see the traffic that
passes through it, including destination sites for unencrypted traffic —
exactly as with any VPN. Public configs and VPN Gate volunteer servers
are operated by third parties; the app warns about this in its
interface. Russia and China exits are excluded.

To work, the app also contacts public services for config lists, DNS,
exit-IP checks, and update checks (GitHub). Those services see the IP
address of those requests.

## Permissions

Only the Android VPN confirmation and notifications. No contacts, SMS,
files, or location permission.

## Contact

Telegram: https://t.me/WallWeb
GitHub: https://github.com/feri437/WallWeb

---

<div dir="rtl" align="right">

# حریم خصوصی وال‌وب

آخرین به‌روزرسانی: ۲۵ دسامبر ۲۰۲۶

وال‌وب رایگان و متن‌باز است؛ حساب، اشتراک، تبلیغ و ردیاب ندارد و
داده‌ای نمی‌فروشد. لاگ‌ها روی گوشی می‌مانند مگر خودت بفرستی.

شمارشگر آنلاین مستعار است، ناشناس نیست: وقتی صفحه اصلی باز است حدود
هر ۶۰ ثانیه یک هش روزانه به سرور شمارشگر فرستاده می‌شود، سرور آی‌پی
منبع را می‌بیند و امکان خاموش‌کردنش نیست.

ترافیک از مسیر شخص ثالثی که انتخاب می‌کنی رد می‌شود (WARP، کانفیگ
عمومی، VPN Gate، تور، BelNet) و گرداننده آن مسیر ترافیک عبوری را
می‌بیند؛ برنامه داخل خودش این را می‌گوید. خروجی روسیه و چین حذف شده‌اند.

تماس: https://t.me/WallWeb

</div>
