# wordlist

Wordlists for FuzzMe and general recon.

## hosts.txt

**200** پرکاربردترین host/subdomain برای کشف virtual host و host header fuzzing.

- استفاده با FuzzMe از هر مسیری:  
  `fuzzme -j scan.json --word`  
  یا با مسیر صریح:  
  `fuzzme -j scan.json -w wordlist/hosts.txt`
- یک host در هر خط؛ خطوط خالی نادیده گرفته می‌شوند.

شامل: زیردامنه‌های رایج (www, admin, api, dev, staging, …)، سرویس‌ها (mail, cpanel, vpn, …)، محیط‌ها (prod, uat, demo, …)، و نام‌های پرکاربرد اپ و ابزار (jenkins, grafana, gitlab, …).
