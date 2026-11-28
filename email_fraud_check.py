#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
email_fraud_check.py - analyse email headers for evidence of where a sender really is, whether
they hide behind anonymisation tools (VPN, proxy, Tor, alias forwarders, disposable addresses),
and whether their addresses or IP addresses are listed on public abuse and spam databases.

Input : one header file (.txt or .eml) or a folder of them, one email per file.
Output: a console summary and a report folder holding one .txt report per email, summary.txt
        (with cross-email correlation), summary.csv and results.json.

Usage:
    python3 email_fraud_check.py PATH [--country CC] [--offline] [--traceroute] [--out DIR]
    python3 email_fraud_check.py          (asks for the path; drag a file or folder in)

The location checks test whether the sender is in one country, given as a two-letter ISO 3166
code with --country (default AU, Australia).

Runs on Windows, macOS and Linux with Python 3.8 or newer. Standard library only. For countries
other than Australia the timezone check needs the IANA timezone database, which macOS and Linux
include; on Windows install it with "py -3 -m pip install tzdata".
"""
#
# Ben Jancovich, 2026
#
# MIT licence.

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import html as htmllib
import io
import statistics
import difflib
import email.header
import email.policy
import email.utils
import functools
import hashlib
import ipaddress
import json
import locale
import math
import os
import re
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from email.parser import HeaderParser

try:
    import zoneinfo  # Python 3.9 and later
except ImportError:
    zoneinfo = None

VERSION = "1.0"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
USER_AGENT = "email-header-check/" + VERSION

# ----------------------------------------------------------------------------------------------
# Scoring. The point values and thresholds are arbitrary choices, not calibrated probabilities.
# ----------------------------------------------------------------------------------------------
SEVERITY_POINTS = {"info": 0, "weak": 1, "moderate": 3, "strong": 6}
SEVERITY_RANK = {"strong": 0, "moderate": 1, "weak": 2, "info": 3}
DOWNGRADE = {"strong": "moderate", "moderate": "weak", "weak": "info", "info": "info"}


def level_for(score):
    if score >= 12:
        return "HIGHLY SUSPICIOUS"
    if score >= 6:
        return "SUSPICIOUS"
    if score >= 3:
        return "MINOR WARNING SIGNS"
    return "NO SIGNIFICANT WARNING SIGNS"


# ----------------------------------------------------------------------------------------------
# Reference data
# ----------------------------------------------------------------------------------------------
# Mainland Australia and Lord Howe Island UTC offsets, in minutes. External territories
# (Christmas Is. +0700, Cocos +0630, Norfolk Is. +1100/+1200) are deliberately left out.
AU_OFFSETS = {
    480: ("AWST (Western Australia)",
          "also China, Hong Kong, Taiwan, Singapore, Malaysia, the Philippines, Bali and Irkutsk"),
    570: ("ACST (South Australia in winter; Northern Territory all year)", "no other major country"),
    600: ("AEST (Queensland all year; NSW, ACT, Victoria, Tasmania in winter)",
          "also Papua New Guinea, Guam and Vladivostok"),
    630: ("ACDT (South Australia in summer) or Lord Howe Island in winter", "no other country"),
    660: ("AEDT (NSW, ACT, Victoria, Tasmania in summer only)",
          "also Solomon Islands, New Caledonia, Vanuatu, Sakhalin and Magadan"),
}

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "rocketmail.com", "aol.com", "icloud.com", "me.com", "mac.com",
    "gmx.com", "gmx.net", "mail.com", "email.com", "yandex.com", "yandex.ru", "mail.ru",
    "inbox.ru", "list.ru", "bk.ru", "zoho.com", "zohomail.com", "qq.com", "163.com", "126.com",
    "sina.com", "naver.com", "rediffmail.com", "web.de", "libero.it", "fastmail.com",
    "hushmail.com", "inbox.com", "usa.com", "aim.com", "outlook.com.au", "hotmail.com.au",
    "yahoo.com.au", "live.com.au",
}
FREEMAIL_FAMILY_RE = re.compile(
    r"^(yahoo|ymail|hotmail|live|outlook|msn|gmx|yandex|aol|libero|orange|rediffmail|zoho)\."
    r"(com|net|org|co\.uk|com\.au|fr|de|it|es|ca|in|ru|jp|co\.jp|com\.br|ie|nl|be|se|dk|no|fi"
    r"|at|ch|pl|cz|co\.nz|co\.za|com\.mx|com\.ar|ua|kz|by|co\.in|com\.sg|com\.ph|com\.my)$")

AU_ISP_MAIL_DOMAINS = {
    "bigpond.com", "bigpond.net.au", "telstra.com", "optusnet.com.au", "iinet.net.au",
    "westnet.com.au", "internode.on.net", "tpg.com.au", "adam.com.au", "dodo.com.au",
    "aapt.net.au", "ozemail.com.au", "exetel.com.au", "netspace.net.au", "people.net.au",
    "aussiebb.com.au", "aussiebroadband.com.au", "spin.net.au", "harboursat.com.au",
}

# Countries the location checks can test for: ISO 3166-1 alpha-2 and alpha-3 codes, international
# dialling prefix(es) from the ITU-T E.164 assignments (comma-separated), and English short name.
# Prefixes shared by several countries (+1, +7, +44, +61 and others) are listed for each of them,
# so a phone number with a shared prefix counts as consistent with every country that uses it.
# North American Numbering Plan members other than the US and Canada are listed by area code.
# XK and XKX (Kosovo) are not ISO codes, but geolocation services and the EU use them.
COUNTRY_TABLE = """\
AD AND 376 Andorra
AE ARE 971 United Arab Emirates
AF AFG 93 Afghanistan
AG ATG 1268 Antigua and Barbuda
AI AIA 1264 Anguilla
AL ALB 355 Albania
AM ARM 374 Armenia
AO AGO 244 Angola
AQ ATA 672 Antarctica
AR ARG 54 Argentina
AS ASM 1684 American Samoa
AT AUT 43 Austria
AU AUS 61 Australia
AW ABW 297 Aruba
AX ALA 358 Aland Islands
AZ AZE 994 Azerbaijan
BA BIH 387 Bosnia and Herzegovina
BB BRB 1246 Barbados
BD BGD 880 Bangladesh
BE BEL 32 Belgium
BF BFA 226 Burkina Faso
BG BGR 359 Bulgaria
BH BHR 973 Bahrain
BI BDI 257 Burundi
BJ BEN 229 Benin
BL BLM 590 Saint Barthelemy
BM BMU 1441 Bermuda
BN BRN 673 Brunei
BO BOL 591 Bolivia
BQ BES 599 Caribbean Netherlands
BR BRA 55 Brazil
BS BHS 1242 Bahamas
BT BTN 975 Bhutan
BV BVT 47 Bouvet Island
BW BWA 267 Botswana
BY BLR 375 Belarus
BZ BLZ 501 Belize
CA CAN 1 Canada
CC CCK 61 Cocos (Keeling) Islands
CD COD 243 Democratic Republic of the Congo
CF CAF 236 Central African Republic
CG COG 242 Republic of the Congo
CH CHE 41 Switzerland
CI CIV 225 Cote d'Ivoire
CK COK 682 Cook Islands
CL CHL 56 Chile
CM CMR 237 Cameroon
CN CHN 86 China
CO COL 57 Colombia
CR CRI 506 Costa Rica
CU CUB 53 Cuba
CV CPV 238 Cape Verde
CW CUW 599 Curacao
CX CXR 61 Christmas Island
CY CYP 357 Cyprus
CZ CZE 420 Czechia
DE DEU 49 Germany
DJ DJI 253 Djibouti
DK DNK 45 Denmark
DM DMA 1767 Dominica
DO DOM 1809,1829,1849 Dominican Republic
DZ DZA 213 Algeria
EC ECU 593 Ecuador
EE EST 372 Estonia
EG EGY 20 Egypt
EH ESH 212 Western Sahara
ER ERI 291 Eritrea
ES ESP 34 Spain
ET ETH 251 Ethiopia
FI FIN 358 Finland
FJ FJI 679 Fiji
FK FLK 500 Falkland Islands
FM FSM 691 Micronesia
FO FRO 298 Faroe Islands
FR FRA 33 France
GA GAB 241 Gabon
GB GBR 44 United Kingdom
GD GRD 1473 Grenada
GE GEO 995 Georgia
GF GUF 594 French Guiana
GG GGY 44 Guernsey
GH GHA 233 Ghana
GI GIB 350 Gibraltar
GL GRL 299 Greenland
GM GMB 220 Gambia
GN GIN 224 Guinea
GP GLP 590 Guadeloupe
GQ GNQ 240 Equatorial Guinea
GR GRC 30 Greece
GS SGS 500 South Georgia and the South Sandwich Islands
GT GTM 502 Guatemala
GU GUM 1671 Guam
GW GNB 245 Guinea-Bissau
GY GUY 592 Guyana
HK HKG 852 Hong Kong
HM HMD 672 Heard Island and McDonald Islands
HN HND 504 Honduras
HR HRV 385 Croatia
HT HTI 509 Haiti
HU HUN 36 Hungary
ID IDN 62 Indonesia
IE IRL 353 Ireland
IL ISR 972 Israel
IM IMN 44 Isle of Man
IN IND 91 India
IO IOT 246 British Indian Ocean Territory
IQ IRQ 964 Iraq
IR IRN 98 Iran
IS ISL 354 Iceland
IT ITA 39 Italy
JE JEY 44 Jersey
JM JAM 1876,1658 Jamaica
JO JOR 962 Jordan
JP JPN 81 Japan
KE KEN 254 Kenya
KG KGZ 996 Kyrgyzstan
KH KHM 855 Cambodia
KI KIR 686 Kiribati
KM COM 269 Comoros
KN KNA 1869 Saint Kitts and Nevis
KP PRK 850 North Korea
KR KOR 82 South Korea
KW KWT 965 Kuwait
KY CYM 1345 Cayman Islands
KZ KAZ 7 Kazakhstan
LA LAO 856 Laos
LB LBN 961 Lebanon
LC LCA 1758 Saint Lucia
LI LIE 423 Liechtenstein
LK LKA 94 Sri Lanka
LR LBR 231 Liberia
LS LSO 266 Lesotho
LT LTU 370 Lithuania
LU LUX 352 Luxembourg
LV LVA 371 Latvia
LY LBY 218 Libya
MA MAR 212 Morocco
MC MCO 377 Monaco
MD MDA 373 Moldova
ME MNE 382 Montenegro
MF MAF 590 Saint Martin
MG MDG 261 Madagascar
MH MHL 692 Marshall Islands
MK MKD 389 North Macedonia
ML MLI 223 Mali
MM MMR 95 Myanmar
MN MNG 976 Mongolia
MO MAC 853 Macau
MP MNP 1670 Northern Mariana Islands
MQ MTQ 596 Martinique
MR MRT 222 Mauritania
MS MSR 1664 Montserrat
MT MLT 356 Malta
MU MUS 230 Mauritius
MV MDV 960 Maldives
MW MWI 265 Malawi
MX MEX 52 Mexico
MY MYS 60 Malaysia
MZ MOZ 258 Mozambique
NA NAM 264 Namibia
NC NCL 687 New Caledonia
NE NER 227 Niger
NF NFK 672 Norfolk Island
NG NGA 234 Nigeria
NI NIC 505 Nicaragua
NL NLD 31 Netherlands
NO NOR 47 Norway
NP NPL 977 Nepal
NR NRU 674 Nauru
NU NIU 683 Niue
NZ NZL 64 New Zealand
OM OMN 968 Oman
PA PAN 507 Panama
PE PER 51 Peru
PF PYF 689 French Polynesia
PG PNG 675 Papua New Guinea
PH PHL 63 Philippines
PK PAK 92 Pakistan
PL POL 48 Poland
PM SPM 508 Saint Pierre and Miquelon
PN PCN 64 Pitcairn Islands
PR PRI 1787,1939 Puerto Rico
PS PSE 970 Palestine
PT PRT 351 Portugal
PW PLW 680 Palau
PY PRY 595 Paraguay
QA QAT 974 Qatar
RE REU 262 Reunion
RO ROU 40 Romania
RS SRB 381 Serbia
RU RUS 7 Russia
RW RWA 250 Rwanda
SA SAU 966 Saudi Arabia
SB SLB 677 Solomon Islands
SC SYC 248 Seychelles
SD SDN 249 Sudan
SE SWE 46 Sweden
SG SGP 65 Singapore
SH SHN 290 Saint Helena
SI SVN 386 Slovenia
SJ SJM 47 Svalbard and Jan Mayen
SK SVK 421 Slovakia
SL SLE 232 Sierra Leone
SM SMR 378 San Marino
SN SEN 221 Senegal
SO SOM 252 Somalia
SR SUR 597 Suriname
SS SSD 211 South Sudan
ST STP 239 Sao Tome and Principe
SV SLV 503 El Salvador
SX SXM 1721 Sint Maarten
SY SYR 963 Syria
SZ SWZ 268 Eswatini
TC TCA 1649 Turks and Caicos Islands
TD TCD 235 Chad
TF ATF 262 French Southern Territories
TG TGO 228 Togo
TH THA 66 Thailand
TJ TJK 992 Tajikistan
TK TKL 690 Tokelau
TL TLS 670 Timor-Leste
TM TKM 993 Turkmenistan
TN TUN 216 Tunisia
TO TON 676 Tonga
TR TUR 90 Turkey
TT TTO 1868 Trinidad and Tobago
TV TUV 688 Tuvalu
TW TWN 886 Taiwan
TZ TZA 255 Tanzania
UA UKR 380 Ukraine
UG UGA 256 Uganda
UM UMI 1 United States Minor Outlying Islands
US USA 1 United States
UY URY 598 Uruguay
UZ UZB 998 Uzbekistan
VA VAT 39,379 Vatican City
VC VCT 1784 Saint Vincent and the Grenadines
VE VEN 58 Venezuela
VG VGB 1284 British Virgin Islands
VI VIR 1340 United States Virgin Islands
VN VNM 84 Vietnam
VU VUT 678 Vanuatu
WF WLF 681 Wallis and Futuna
WS WSM 685 Samoa
XK XKX 383 Kosovo
YE YEM 967 Yemen
YT MYT 262 Mayotte
ZA ZAF 27 South Africa
ZM ZMB 260 Zambia
ZW ZWE 263 Zimbabwe
"""
COUNTRIES = {}
for _line in COUNTRY_TABLE.splitlines():
    _cc, _cc3, _dial, _name = _line.split(" ", 3)
    COUNTRIES[_cc] = (_name, tuple(_dial.split(",")), _cc3)
COUNTRY_ALIASES = {"UK": "GB"}

# Mail services built for anonymity. Legitimate privacy-minded people use them too.
PRIVACY_MAIL = {
    "proton.me", "protonmail.com", "protonmail.ch", "pm.me", "tutanota.com", "tutanota.de",
    "tutamail.com", "tuta.io", "tuta.com", "keemail.me", "mailfence.com", "cock.li",
    "riseup.net", "disroot.org", "onionmail.org", "startmail.com", "posteo.de", "posteo.net",
    "countermail.com", "hushmail.com", "mail2tor.com", "criptext.com", "dnmx.org",
    "cyberfear.com", "msgsafe.io", "elude.in", "airmail.cc", "danwin1210.de",
}

# Alias forwarders hide the real mailbox behind a throw-away address.
ALIAS_FORWARDERS = {
    "privaterelay.appleid.com": "Apple Hide My Email",
    "duck.com": "DuckDuckGo Email Protection",
    "mozmail.com": "Firefox Relay",
    "simplelogin.com": "SimpleLogin", "simplelogin.co": "SimpleLogin",
    "simplelogin.fr": "SimpleLogin", "aleeas.com": "SimpleLogin", "slmail.me": "SimpleLogin",
    "8alias.com": "SimpleLogin", "8shield.net": "SimpleLogin", "dralias.com": "SimpleLogin",
    "silomails.com": "SimpleLogin",
    "anonaddy.com": "addy.io (AnonAddy)", "anonaddy.me": "addy.io (AnonAddy)",
    "addy.io": "addy.io (AnonAddy)",
    "33mail.com": "33Mail",
    "passmail.net": "Proton Pass alias", "passmail.com": "Proton Pass alias",
    "passinbox.com": "Proton Pass alias", "passfwd.com": "Proton Pass alias",
    "burnermail.io": "Burner Mail",
    "relay.firefox.com": "Firefox Relay",
}

# Built-in disposable-address domains. A larger community list is downloaded when online.
DISPOSABLE_BUILTIN = {
    "mailinator.com", "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
    "guerrillamailblock.com", "sharklasers.com", "grr.la", "pokemail.net", "spam4.me",
    "10minutemail.com", "10minutemail.net", "temp-mail.org", "tempmail.com", "tempmail.net",
    "temp-mail.io", "tempmailo.com", "tempr.email", "discard.email", "yopmail.com", "yopmail.fr",
    "yopmail.net", "trashmail.com", "trashmail.de", "getnada.com", "nada.email", "maildrop.cc",
    "mailnesia.com", "mintemail.com", "throwawaymail.com", "fakeinbox.com", "mohmal.com",
    "emailondeck.com", "dispostable.com", "mailcatch.com", "mytemp.email", "tempinbox.com",
    "moakt.com", "1secmail.com", "1secmail.net", "1secmail.org", "mailpoof.com",
    "inboxkitten.com", "mail.tm", "tmpmail.org", "emailfake.com", "fakemail.net",
    "spamgourmet.com", "mailsac.com", "harakirimail.com", "byom.de", "dropmail.me", "10mail.org",
    "emltmp.com", "spambox.us", "cuvox.de", "armyspy.com", "dayrep.com", "einrot.com",
    "fleckens.hu", "gustr.com", "jourrapide.com", "rhyta.com", "superrito.com", "teleworm.us",
}
DISPOSABLE_LIST_URLS = [
    "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/"
    "disposable_email_blocklist.conf",
    "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/"
    "disposable_email_blocklist.conf",
]
TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"

# Hostname suffixes of large mail providers and mail-filtering services. A hop through one of
# these is provider infrastructure: its IP says nothing about where the sender sits.
PROVIDER_SUFFIXES = [
    "google.com", "googlemail.com", "gmail.com", "outlook.com", "hotmail.com", "live.com",
    "office365.com", "microsoft.com", "yahoo.com", "yahoodns.net", "yahoo.net", "aol.com",
    "icloud.com", "me.com", "apple.com", "mac.com", "zoho.com", "zohomail.com",
    "protonmail.ch", "proton.me", "protonmail.com", "gmx.net", "gmx.com", "web.de", "mail.ru",
    "yandex.net", "yandex.ru", "amazonses.com", "sendgrid.net", "mailgun.org", "mailgun.net",
    "mcsv.net", "mandrillapp.com", "sparkpostmail.com", "mimecast.com", "pphosted.com",
    "ppe-hosted.com", "messagelabs.com", "iphmx.com", "barracudanetworks.com",
    "mailchannels.net", "fastmail.com", "messagingengine.com", "tutanota.de", "qq.com",
    "163.com", "netease.com", "mailcontrol.com",
]
# Published outbound mail ranges (Google: _spf.google.com; Microsoft: Exchange Online
# Protection documentation). 2603:1000::/24 is Microsoft address space seen on internal
# Exchange Online hops.
PROVIDER_NETS = [ipaddress.ip_network(n) for n in (
    "209.85.128.0/17", "74.125.0.0/16", "64.233.160.0/19", "66.102.0.0/20", "66.249.80.0/20",
    "72.14.192.0/18", "108.177.8.0/21", "173.194.0.0/16", "172.217.0.0/19",
    "172.217.32.0/20", "172.217.128.0/19", "172.217.160.0/20", "172.217.192.0/19",
    "172.253.56.0/21", "172.253.112.0/20", "216.58.192.0/19", "35.190.247.0/24",
    "2001:4860:4000::/36", "2404:6800:4000::/36", "2607:f8b0:4000::/36", "2800:3f0:4000::/36",
    "2a00:1450:4000::/36", "2c0f:fb50:4000::/36",
    "40.92.0.0/15", "40.107.0.0/16", "52.100.0.0/15", "52.102.0.0/16", "52.103.0.0/17",
    "104.47.0.0/17", "2a01:111:f400::/48", "2a01:111:f403::/48", "2603:1000::/24",
)]
# Inbound gateways: the first hop received by one of these (or by the recipient's own domain)
# marks the boundary between the sender's side and the recipient's side of the route.
INBOUND_GATEWAY_SUFFIXES = [
    "mail.protection.outlook.com", "mx.google.com", "pphosted.com", "mimecast.com",
    "iphmx.com", "messagelabs.com", "mail.icloud.com", "yahoodns.net", "barracudanetworks.com",
    "mailcontrol.com", "mx.zoho.com", "mx.cloudflare.net", "ppe-hosted.com",
]

EXPLICIT_IP_HEADERS = [
    "X-Originating-IP", "X-Sender-IP", "X-Client-IP", "X-Forwarded-For", "X-Real-IP",
    "X-Source-IP", "X-AOL-IP", "X-Yahoo-Post-IP", "X-Originating-Client-IP", "X-Remote-IP",
    "X-Sender-Ip-Address", "X-MS-Exchange-Organization-OriginalClientIPAddress",
]

# Microsoft 365 mailbox region tokens seen in Message-IDs (e.g. "...ausprd01.prod.outlook.com").
MS_REGIONS = {
    "aus": ("Australia", "AU"), "nam": ("North America", None), "eur": ("Europe", None),
    "apc": ("Asia-Pacific (not Australia)", None), "gbr": ("United Kingdom", "GB"),
    "jpn": ("Japan", "JP"), "ind": ("India", "IN"), "can": ("Canada", "CA"),
    "kor": ("Korea", "KR"), "lam": ("Latin America", None), "zaf": ("South Africa", "ZA"),
    "fra": ("France", "FR"), "deu": ("Germany", "DE"), "che": ("Switzerland", "CH"),
    "nor": ("Norway", "NO"), "are": ("United Arab Emirates", "AE"),
}

# Character sets tied to a region: pattern, description, and the ISO 639 language codes that use
# it. A character set counts against the tested country only if none of its languages is used there.
LOCALE_CHARSETS = [
    (r"^(windows-1251|cp1251|koi8-r|koi8-u|iso-8859-5)$", "Cyrillic (Russian, Ukrainian, etc.)",
     {"ru", "uk", "be", "bg", "sr", "mk", "kk", "ky", "tg", "mn"}),
    (r"^(gb2312|gbk|gb18030|big5|hz-gb-2312|x-gbk)$", "Chinese", {"zh"}),
    (r"^(shift_jis|shift-jis|iso-2022-jp|euc-jp|x-sjis)$", "Japanese", {"ja"}),
    (r"^(euc-kr|ks_c_5601-1987|iso-2022-kr)$", "Korean", {"ko"}),
    (r"^(windows-1256|iso-8859-6|cp1256)$", "Arabic", {"ar", "fa", "ur"}),
    (r"^(windows-1255|iso-8859-8|iso-8859-8-i)$", "Hebrew", {"he", "iw", "yi"}),
    (r"^(windows-874|tis-620|iso-8859-11)$", "Thai", {"th"}),
    (r"^(windows-1258)$", "Vietnamese", {"vi"}),
    (r"^(windows-1254|iso-8859-9)$", "Turkish", {"tr"}),
    (r"^(windows-1250|iso-8859-2)$", "Central European",
     {"pl", "cs", "sk", "hu", "sl", "hr", "ro", "bs", "sq", "sr"}),
]

SCRIPT_MAILERS = [
    (r"leaf\s*phpmailer", "Leaf PHPMailer, a PHPMailer variant reported to be sold as a bulk-spam tool"),
    (r"phpmailer", "PHPMailer, a library that websites and scripts use; people do not write personal email with it"),
    (r"swiftmailer|symfony mailer", "Swift/Symfony Mailer, a website and script library"),
    (r"nodemailer", "Nodemailer, a Node.js script library"),
    (r"python|smtplib", "a Python script"),
    (r"java ?mail", "JavaMail, a Java program library"),
    (r"microsoft cdo|cdosys", "Microsoft CDO, used for scripted sending"),
    (r"perl|mime::lite|mail::", "a Perl script"),
    (r"sendblaster|atomic mail|gammadyne|mailking|bulk ?mail|mass ?mail|turbo-?mailer|group ?mail|ems pro",
     "bulk-mailing software"),
]

GENERIC_HELO = re.compile(r"^(localhost|localhost\.localdomain|user|admin|pc|computer|desktop-[a-z0-9]+|"
                          r"win-[a-z0-9]+|laptop-[a-z0-9]+|ylmf-pc|\[?\d+\.\d+\.\d+\.\d+\]?)$", re.I)
DYNAMIC_PTR = re.compile(r"(dyn|dynamic|dsl|pool|dhcp|cable|ppp|dial|broadband|cust|client|"
                         r"residential|static|\d+[-.]\d+[-.]\d+[-.]\d+)", re.I)

# Words in a network's name that suggest a VPN, proxy or rented server. A match is a hint only.
VPN_HOSTING_WORDS = [
    "vpn", "proxy", "tor exit", "hosting", "datacenter", "data center", "datacentre", "server",
    "cloud", "digitalocean", "linode", "akamai connected cloud", "vultr", "choopa",
    "the constant company", "ovh", "hetzner", "contabo", "leaseweb", "m247", "datacamp",
    "cdn77", "packethub", "tefincom", "clouvider", "zenlayer", "gthost", "hostroyale",
    "performive", "xtom", "psychz", "quadranet", "colocrossing", "amazon", "aws",
    "google cloud", "oracle", "alibaba", "tencent", "private internet access", "mullvad",
    "31173 services", "expressvpn", "surfshark", "ipvanish", "highwinds", "proton ag",
    "windscribe", "cyberghost", "hidemyass", "anchorfree", "pango", "nordvpn", "hide.me",
    "purevpn", "privado", "torguard", "astrill", "ivpn", "icloud private relay", "warp",
    "shock hosting", "hostinger", "ionos", "scaleway", "upcloud", "kamatera", "frantech",
    "buyvm", "racknerd", "hostwinds", "servers.com", "g-core", "gcore", "stark industries",
]

IP_DNSBLS = [
    # zone, label, kind, positive-control IP (None where no documented test entry is known)
    ("zen.spamhaus.org", "Spamhaus ZEN", "spamhaus", "127.0.0.2"),
    ("bl.spamcop.net", "SpamCop", "minor", "127.0.0.2"),
    ("b.barracudacentral.org", "Barracuda", "minor", "127.0.0.2"),
    ("psbl.surriel.com", "PSBL", "minor", "127.0.0.2"),
    ("bl.mailspike.net", "Mailspike", "minor", "127.0.0.2"),
    ("ix.dnsbl.manitu.net", "NiX Spam", "minor", "127.0.0.2"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT level 1", "minor", "127.0.0.2"),
    ("all.s5h.net", "s5h.net", "minor", "127.0.0.2"),
    ("bl.blocklist.de", "blocklist.de (attack sources)", "minor", None),
    ("dnsbl.dronebl.org", "DroneBL (proxies, botnets)", "dronebl", None),
    ("rbl.efnetrbl.org", "EFnet RBL (open proxies, Tor)", "efnet", None),
    ("torexit.dan.me.uk", "dan.me.uk Tor exit list", "tor", None),
]
DOMAIN_DBLS = [
    ("dbl.spamhaus.org", "Spamhaus DBL", "dbltest.com"),
    ("multi.surbl.org", "SURBL", "test.surbl.org"),
    ("multi.uribl.com", "URIBL", "test.uribl.com"),
]
SPAMHAUS_CODES = {
    "127.0.0.2": ("SBL: known spam source or spam operation", "strong"),
    "127.0.0.3": ("CSS: IP seen sending low-reputation (snowshoe) spam", "strong"),
    "127.0.0.4": ("XBL: compromised machine, botnet member or open proxy", "strong"),
    "127.0.0.5": ("XBL: compromised machine", "strong"),
    "127.0.0.6": ("XBL: compromised machine", "strong"),
    "127.0.0.7": ("XBL: compromised machine", "strong"),
    "127.0.0.9": ("DROP: hijacked or criminal network", "strong"),
    "127.0.0.10": ("PBL: the ISP lists this as a dynamic/home address", "pbl"),
    "127.0.0.11": ("PBL: Spamhaus lists this as a dynamic/home address", "pbl"),
}
DRONEBL_PROXY_CODES = {"8", "9", "10", "11", "14", "19"}
SECOND_LEVEL = {
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au", "co.uk", "org.uk",
    "ac.uk", "gov.uk", "me.uk", "co.nz", "org.nz", "net.nz", "co.za", "org.za", "com.br",
    "com.ng", "co.in", "net.in", "org.in", "com.pk", "com.ph", "com.my", "com.sg", "com.cn",
    "com.hk", "co.jp", "ne.jp", "co.kr", "com.mx", "com.ar", "com.tr", "co.ke", "com.gh",
    "co.id", "com.vn", "com.bd", "com.eg", "co.th", "com.tw",
}
GENERIC_CCTLDS = {"io", "co", "me", "tv", "ai", "ly", "to", "cc", "ws", "fm", "gg", "sh", "so",
                  "app", "dev", "is", "la", "am", "im", "xyz"}

TEXT_EXTS = {".txt", ".eml", ".text", ".hdr", ".header", ".headers", ".log", ""}


# ----------------------------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------------------------
def unfold(value):
    if value is None:
        return ""
    return re.sub(r"\r?\n[ \t]+", " ", str(value))


def decode_mime(value):
    if not value:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(unfold(value))))
    except Exception:
        return unfold(value)


def norm_ip(s):
    try:
        ip = ipaddress.ip_address(s.strip().strip("[]"))
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_CAND_RE = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")


def extract_ips(s):
    s = re.sub(r"(?i)ipv6:", " ", s)
    found = []
    for c in IPV4_RE.findall(s):
        n = norm_ip(c)
        if n and n not in found:
            found.append(n)
    for c in IPV6_CAND_RE.findall(s):
        for cand in (c, c.strip("."), c.strip(".:")):
            n = norm_ip(cand)
            if n:
                if n not in found:
                    found.append(n)
                break
    return found


def reg_domain(host):
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_match(domain, suffixes):
    d = (domain or "").lower().strip(".")
    for s in suffixes:
        if d == s or d.endswith("." + s):
            return s
    return None


def is_freemail(domain):
    d = (domain or "").lower()
    return d in FREEMAIL or bool(FREEMAIL_FAMILY_RE.match(d))


def addr_domain(addr):
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else ""


def canonical_mailbox(addr):
    """Collapse spellings that deliver to the same inbox: '+tags' everywhere, dots for Gmail."""
    local, _, domain = addr.lower().partition("@")
    local = local.split("+", 1)[0]
    if domain in ("gmail.com", "googlemail.com"):
        local = local.replace(".", "")
        domain = "gmail.com"
    return local + "@" + domain


def parse_date(s):
    if not s:
        return None
    s = re.sub(r"\([^)]*\)", "", s).strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except Exception:
        return None
    return d


def tz_minutes(d):
    if d is None or d.tzinfo is None or d.utcoffset() is None:
        return None
    return int(d.utcoffset().total_seconds() // 60)


def fmt_offset(minutes):
    if minutes is None:
        return "unknown"
    sign = "+" if minutes >= 0 else "-"
    m = abs(minutes)
    return "%s%02d%02d" % (sign, m // 60, m % 60)


def _first_sunday(year, month):
    d = dt.date(year, month, 1)
    return d + dt.timedelta(days=(6 - d.weekday()) % 7)


def au_dst_in_effect(day):
    """Daylight saving in NSW/Vic/Tas/ACT/SA: first Sunday of October to first Sunday of April.
    Returns None on the two change-over days, where the answer depends on the hour."""
    start, end = _first_sunday(day.year, 10), _first_sunday(day.year, 4)
    if day in (start, end):
        return None
    return day >= start or day < end


# ----------------------------------------------------------------------------------------------
# The country the location checks test for
# ----------------------------------------------------------------------------------------------
@functools.lru_cache(maxsize=None)
def country_languages(cc):
    """ISO 639 language codes that the C library's locale list pairs with country `cc` (for
    example CH -> de, fr, it). Python ships that list as locale.locale_alias.

    Unconventional source: the list names the locales C libraries support, not the languages a
    country speaks, so it can include minority and odd entries. An empty set means the list has
    no locale for the country, and the language checks are then not judged."""
    out = set()
    for v in locale.locale_alias.values():
        base = v.split(".")[0].split("@")[0]
        if "_" in base:
            lang, ctry = base.split("_", 1)
            if ctry.upper() == cc:
                out.add(lang.lower())
    return frozenset(out)


def _tz_file(name):
    """Text of a table file of the IANA timezone database (e.g. zone.tab): the system copy
    (macOS, Linux) or the one in the 'tzdata' package (Windows). None if neither is present."""
    if zoneinfo is None:
        return None
    for d in zoneinfo.TZPATH:
        p = os.path.join(d, name)
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                return f.read()
    try:
        import importlib.resources
        return importlib.resources.files("tzdata").joinpath("zoneinfo").joinpath(name).read_text(encoding="utf-8")
    except Exception:
        return None


@functools.lru_cache(maxsize=None)
def zone_table():
    """{country code: [ZoneInfo, ...]} from the timezone database's zone.tab; {} if no usable
    database is installed."""
    text = _tz_file("zone.tab")
    if not text:
        return {}
    out = defaultdict(list)
    try:
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 3:
                out[parts[0]].append(zoneinfo.ZoneInfo(parts[2]))
    except Exception:
        return {}
    return dict(out)


@functools.lru_cache(maxsize=None)
def zone_offsets(z, day):
    """UTC offsets (min) that zone `z` uses during local date `day`: one value, or two on a
    daylight-saving change-over day."""
    out = set()
    for h, m in ((0, 0), (12, 0), (23, 59)):
        u = dt.datetime(day.year, day.month, day.day, h, m, tzinfo=z).utcoffset()
        out.add(int(u.total_seconds() // 60))
    return frozenset(out)


@functools.lru_cache(maxsize=None)
def country_offsets(cc, day):
    """For country `cc`: ({offset in min: [zone names]} for offsets used on `day`, set of offsets
    used at any time in that year). The year is sampled on the 1st and 15th of each month, which
    catches every daylight-saving period because none is shorter than two weeks."""
    on_day, year = defaultdict(list), set()
    for z in zone_table().get(cc, []):
        for o in zone_offsets(z, day):
            on_day[o].append(z.key)
        for mo in range(1, 13):
            for dd in (1, 15):
                year |= zone_offsets(z, dt.date(day.year, mo, dd))
    return dict(on_day), year


@functools.lru_cache(maxsize=None)
def countries_on_offset(off, day, exclude):
    """Names of the countries other than `exclude` with a zone on UTC offset `off` (min) on `day`."""
    return sorted({COUNTRIES[cc][0] for cc, zones in zone_table().items()
                   if cc != exclude and cc in COUNTRIES and any(off in zone_offsets(z, day) for z in zones)})


class Target:
    """The country the location checks test for (--country; Australia by default). Australia
    keeps its hand-written rules (timezones, mobile format, ISP domains, form box); other countries
    use the generic data below and skip the Australia-only checks."""

    def __init__(self, code):
        code = code.strip().upper()
        code = COUNTRY_ALIASES.get(code, code)
        if code not in COUNTRIES:
            raise ValueError("unknown country code '%s'; give a two-letter ISO 3166 code such as "
                             "AU, NZ or GB" % code)
        self.code = code
        self.name, self.dials, self.code3 = COUNTRIES[code]
        self.tld = "uk" if code == "GB" else code.lower()
        self.languages = country_languages(code)
        # Regional English settings that are common software defaults, so say little about location
        self.default_regions = {"US", "GB", "NZ"} if code == "AU" else {"US", "GB"}

    def limits(self):
        """Plain-language list of the location checks that cannot run for this country."""
        out = []
        if self.code != "AU":
            out.append("The local mobile-number format, local ISP mail domains and the web form's "
                       "latitude/longitude box are known only for Australia, so they are not checked.")
            if not zone_table():
                out.append("No timezone database was found, so timezone offsets are not compared with "
                           "%s (on Windows, install one with: py -3 -m pip install tzdata)." % self.name)
            elif not zone_table().get(self.code):
                out.append("The timezone database lists no timezone for %s, so timezone offsets are not "
                           "compared with it." % self.name)
        if not self.languages:
            out.append("No language list is known for %s, so mail-program language, reply-line "
                       "language and character sets are not judged." % self.name)
        return out


TARGET = Target("AU")  # replaced in main() by --country


def scripts_in(text):
    found = set()
    for ch in text:
        if ch.isalpha():
            try:
                found.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return found


def shannon_bits(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def wrap(text, indent="    ", width=100):
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=indent)


# ----------------------------------------------------------------------------------------------
# Network layer: HTTPS APIs, DNS-over-HTTPS, system DNS (for blocklists) and caching
# ----------------------------------------------------------------------------------------------
class Net:
    def __init__(self, enabled, timeout, keys, downloads):
        self.enabled = enabled
        self.timeout = timeout
        self.keys = keys
        self.downloads = downloads
        self.cache = {}
        self.warnings = []
        self._last = {}
        self._lock = threading.Lock()
        self.ssl_ctx = ssl.create_default_context()
        self._tor = None
        self._disposable = None
        self._controls = {}
        # proxycheck.io allows about 100 keyless checks per day; keep a margin
        self.proxycheck_budget = 90

    def warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def http(self, url, headers=None, data=None, min_interval=0.0):
        if not self.enabled:
            return None
        key = ("http", url, data)
        if key in self.cache:
            return self.cache[key]
        host = urllib.parse.urlsplit(url).hostname or url
        # Reserve a start time under the lock so parallel threads respect each service's pace
        with self._lock:
            now = time.time()
            slot = max(now, self._last.get(host, 0.0) + min_interval)
            self._last[host] = slot
        if slot > now:
            time.sleep(slot - now)
        h = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
        if headers:
            h.update(headers)
        req = urllib.request.Request(url, data=data, headers=h)
        result = None
        try:
            ctx = self.ssl_ctx if url.startswith("https") else None
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as r:
                result = (r.status, r.read(), r.geturl())
        except urllib.error.HTTPError as e:
            try:
                body = e.read()
            except Exception:
                body = b""
            result = (e.code, body, url)
        except urllib.error.URLError as e:
            if "CERTIFICATE_VERIFY_FAILED" in str(e.reason):
                self.warn("HTTPS certificate check failed for %s (backup services were used where "
                          "they exist). On macOS with Python from python.org, run 'Install "
                          "Certificates.command' in Applications > Python 3.x. On a work or "
                          "workplace network, the network may be intercepting HTTPS." % host)
            else:
                self.warn("Could not reach %s: %s" % (host, e.reason))
        except (socket.timeout, TimeoutError):
            self.warn("Timed out contacting %s" % host)
        except Exception as e:  # network code must never stop the analysis
            self.warn("Error contacting %s: %s" % (host, e))
        self.cache[key] = result
        return result

    def http_json(self, url, headers=None, data=None, min_interval=0.0):
        r = self.http(url, headers=headers, data=data, min_interval=min_interval)
        if not r:
            return None, None
        try:
            return r[0], json.loads(r[1].decode("utf-8", "replace"))
        except ValueError:
            return r[0], None

    # --- DNS over HTTPS (record types the standard library cannot query) -------------------
    def doh(self, name, rtype):
        key = ("doh", name, rtype)
        if key in self.cache:
            return self.cache[key]
        q = urllib.parse.quote(name)
        out = None
        for base in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
            status, j = self.http_json("%s?name=%s&type=%s" % (base, q, rtype),
                                       headers={"Accept": "application/dns-json"})
            if status == 200 and isinstance(j, dict) and "Status" in j:
                out = j
                break
        self.cache[key] = out
        return out

    def records(self, name, rtype):
        """List of record strings; [] when none exist; None when the lookup itself failed."""
        j = self.doh(name, rtype)
        if j is None:
            return None
        num = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16, "PTR": 12, "NS": 2}[rtype]
        out = []
        for a in j.get("Answer") or []:
            if a.get("type") == num:
                data = a.get("data", "")
                if rtype == "TXT":
                    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
                    data = "".join(parts) if parts else data
                out.append(data)
        return out

    # --- System resolver, used for blocklists (they refuse public DoH resolvers) ------------
    def sys_resolve(self, name, timeout=6.0):
        key = ("sys", name)
        if key in self.cache:
            return self.cache[key]
        box = {}

        def work():
            try:
                box["ips"] = socket.gethostbyname_ex(name)[2]
            except socket.gaierror as e:
                again = getattr(socket, "EAI_AGAIN", None)
                box["res"] = "error" if (again is not None and e.errno == again) else []
            except Exception:
                box["res"] = "error"

        t = threading.Thread(target=work, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            res = "timeout"
        elif "ips" in box:
            res = box["ips"]
        else:
            res = box.get("res", "error")
        self.cache[key] = res
        return res

    # --- Downloaded lists --------------------------------------------------------------------
    def tor_exits(self):
        if self._tor is None:
            self._tor = set()
            if self.enabled and self.downloads:
                r = self.http(TOR_EXIT_LIST_URL)
                if r and r[0] == 200:
                    for line in r[1].decode("utf-8", "replace").splitlines():
                        n = norm_ip(line)
                        if n:
                            self._tor.add(n)
                if not self._tor:
                    self.warn("Could not download the Tor Project exit-node list.")
        return self._tor

    def disposable(self):
        if self._disposable is None:
            self._disposable = set(DISPOSABLE_BUILTIN)
            if self.enabled and self.downloads:
                got = False
                for url in DISPOSABLE_LIST_URLS:
                    r = self.http(url)
                    if r and r[0] == 200:
                        for line in r[1].decode("utf-8", "replace").splitlines():
                            line = line.strip().lower()
                            if line and not line.startswith("#"):
                                self._disposable.add(line)
                        got = True
                        break
                if not got:
                    self.warn("Could not download the community disposable-domain list; "
                              "using the built-in list only.")
        return self._disposable

    # --- Blocklists ----------------------------------------------------------------------------
    @staticmethod
    def _reverse(ip):
        a = ipaddress.ip_address(ip)
        if a.version == 4:
            return ".".join(reversed(ip.split(".")))
        return ".".join(reversed(a.exploded.replace(":", "")))

    def control_ok(self, zone, test_name):
        """Positive control: a list's documented test entry must come back as listed."""
        if test_name is None:
            return None
        if zone not in self._controls:
            r = self.sys_resolve(test_name + "." + zone)
            # URIBL and SURBL answer 127.0.0.1 to mean "query refused", not "listed"
            refused_code = "127.0.0.1" if zone in ("multi.uribl.com", "multi.surbl.org") else None
            self._controls[zone] = isinstance(r, list) and any(
                x.startswith("127.") and not x.startswith("127.255.255.") and x != refused_code
                for x in r)
        return self._controls[zone]

    def dnsbl_ip(self, ip):
        if not self.enabled:
            return []
        rev = self._reverse(ip)
        results = [None] * len(IP_DNSBLS)

        def one(i, entry):
            zone, label, kind, test_ip = entry
            ans = self.sys_resolve(rev + "." + zone)
            ctl = self.control_ok(zone, self._reverse(test_ip) if test_ip else None)
            results[i] = {"zone": zone, "label": label, "kind": kind, "answer": ans, "control": ctl}

        threads = [threading.Thread(target=one, args=(i, e), daemon=True)
                   for i, e in enumerate(IP_DNSBLS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        return [interpret_ip_dnsbl(r) for r in results if r]

    def dbl_domain(self, domain):
        if not self.enabled:
            return []
        out = []
        for zone, label, test in DOMAIN_DBLS:
            ans = self.sys_resolve(domain + "." + zone)
            ctl = self.control_ok(zone, test)
            out.append(interpret_domain_dbl(zone, label, ans, ctl))
        return out


def interpret_ip_dnsbl(r):
    zone, kind, ans = r["zone"], r["kind"], r["answer"]
    out = {"list": r["label"], "zone": zone, "listed": False, "status": "", "codes": [],
           "kind": kind, "meaning": "", "control": r["control"]}
    if ans == "timeout" or ans == "error":
        out["status"] = "no answer (" + ans + ")"
        return out
    if not ans:
        out["status"] = "not listed"
        return out
    codes = sorted(set(ans))
    out["codes"] = codes
    if any(c.startswith("127.255.255.") for c in codes):
        out["status"] = "refused (your DNS resolver is blocked by this list; try a home connection)"
        return out
    out["listed"] = True
    out["status"] = "LISTED " + ",".join(codes)
    meanings = []
    if kind == "spamhaus":
        for c in codes:
            meanings.append(SPAMHAUS_CODES.get(c, ("listed (" + c + ")", "strong"))[0])
    elif kind == "dronebl":
        proxy = any(c.split(".")[-1] in DRONEBL_PROXY_CODES for c in codes)
        meanings.append("open proxy or abused VPN" if proxy else "botnet or abuse source")
        out["kind"] = "proxy" if proxy else "minor"
    elif kind == "efnet":
        last = {c.split(".")[-1] for c in codes}
        if "4" in last:
            meanings.append("Tor node")
            out["kind"] = "tor"
        elif "1" in last:
            meanings.append("open proxy")
            out["kind"] = "proxy"
        else:
            meanings.append("spam or flooding source")
            out["kind"] = "minor"
    elif kind == "tor":
        meanings.append("Tor exit node")
    else:
        meanings.append("listed as a spam or abuse source")
    out["meaning"] = "; ".join(meanings)
    if out["control"] is False:
        out["status"] += " (unverified: this list failed its test-entry check from your resolver)"
    return out


def interpret_domain_dbl(zone, label, ans, ctl):
    out = {"list": label, "zone": zone, "listed": False, "status": "", "codes": [], "control": ctl}
    if ans in ("timeout", "error"):
        out["status"] = "no answer (" + ans + ")"
        return out
    if not ans:
        out["status"] = "not listed"
        return out
    codes = sorted(set(ans))
    out["codes"] = codes
    refused = any(c.startswith("127.255.255.") for c in codes) or (
        zone in ("multi.uribl.com", "multi.surbl.org") and codes == ["127.0.0.1"]) or \
        "127.0.1.255" in codes
    if refused:
        out["status"] = "refused (your DNS resolver is blocked by this list)"
        return out
    out["listed"] = True
    out["status"] = "LISTED " + ",".join(codes)
    if ctl is False:
        out["status"] += " (unverified)"
    return out


# ----------------------------------------------------------------------------------------------
# Third-party lookups
# ----------------------------------------------------------------------------------------------
def rir_name(url, port43):
    s = ((url or "") + " " + (port43 or "")).lower()
    for key, name in (("apnic", "APNIC (Asia-Pacific registry, includes Australia)"),
                      ("arin", "ARIN (North America registry)"),
                      ("ripe", "RIPE NCC (Europe, Middle East, Central Asia registry)"),
                      ("lacnic", "LACNIC (Latin America registry)"),
                      ("afrinic", "AFRINIC (Africa registry)")):
        if key in s:
            return name
    return ""


def _vcard_fields(entity):
    fn, emails = "", []
    v = entity.get("vcardArray")
    if isinstance(v, list) and len(v) > 1 and isinstance(v[1], list):
        for item in v[1]:
            if isinstance(item, list) and len(item) >= 4:
                if item[0] == "fn" and isinstance(item[3], str):
                    fn = item[3]
                elif item[0] == "email" and isinstance(item[3], str):
                    emails.append(item[3])
    return fn, emails


def rdap_ip(net, ip):
    r = net.http("https://rdap.org/ip/" + ip)
    if not r or r[0] != 200:
        return None
    try:
        j = json.loads(r[1].decode("utf-8", "replace"))
    except ValueError:
        return None
    out = {"name": j.get("name", ""), "handle": j.get("handle", ""), "country": j.get("country", ""),
           "range": "", "rir": rir_name(r[2], j.get("port43")), "orgs": [], "abuse": []}
    cidrs = j.get("cidr0_cidrs") or []
    if cidrs:
        out["range"] = ", ".join("%s/%s" % (c.get("v4prefix") or c.get("v6prefix"), c.get("length"))
                                 for c in cidrs)
    elif j.get("startAddress"):
        out["range"] = "%s - %s" % (j.get("startAddress"), j.get("endAddress"))

    def walk(ents):
        for e in ents or []:
            fn, emails = _vcard_fields(e)
            roles = e.get("roles") or []
            if fn and ("registrant" in roles or "administrative" in roles) and fn not in out["orgs"]:
                out["orgs"].append(fn)
            if "abuse" in roles:
                out["abuse"].extend(x for x in emails if x not in out["abuse"])
            walk(e.get("entities"))

    walk(j.get("entities"))
    return out


def rdap_domain(net, domain):
    r = net.http("https://rdap.org/domain/" + urllib.parse.quote(domain))
    if not r or r[0] != 200:
        return None
    try:
        j = json.loads(r[1].decode("utf-8", "replace"))
    except ValueError:
        return None
    out = {"registered": None, "registrar": ""}
    for ev in j.get("events") or []:
        if ev.get("eventAction") == "registration":
            try:
                out["registered"] = dt.datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except (ValueError, KeyError):
                pass
    for e in j.get("entities") or []:
        if "registrar" in (e.get("roles") or []):
            out["registrar"] = _vcard_fields(e)[0]
    return out


def ipapi_batch(net, ips):
    """ip-api.com free batch endpoint (HTTP only on the free tier; 15 batches per minute)."""
    fields = ("status,message,country,countryCode,regionName,city,timezone,offset,isp,org,as,"
              "asname,reverse,mobile,proxy,hosting,query")
    todo = [ip for ip in ips if ("ipapi", ip) not in net.cache]
    for i in range(0, len(todo), 100):
        chunk = todo[i:i + 100]
        status, j = net.http_json("http://ip-api.com/batch?fields=" + fields,
                                  headers={"Content-Type": "application/json"},
                                  data=json.dumps(chunk).encode(), min_interval=4.5)
        if status == 200 and isinstance(j, list):
            for ip, item in zip(chunk, j):
                net.cache[("ipapi", ip)] = item if item.get("status") == "success" else None
    return {ip: net.cache.get(("ipapi", ip)) for ip in ips}


def ipwho(net, ip):
    status, j = net.http_json("https://ipwho.is/" + ip, min_interval=0.5)
    if status == 200 and isinstance(j, dict) and j.get("success"):
        return j
    return None


def proxycheck(net, ip):
    key = net.keys.get("PROXYCHECK_API_KEY")
    url = "https://proxycheck.io/v2/%s?vpn=1&asn=1&risk=1%s" % (ip, ("&key=" + key) if key else "")
    if not key and ("http", url, None) not in net.cache:
        with net._lock:
            if net.proxycheck_budget <= 0:
                net.warn("proxycheck.io was skipped after 90 checks to stay inside its free daily "
                         "limit. Add a free PROXYCHECK_API_KEY to api_keys.txt to check more.")
                return None
            net.proxycheck_budget -= 1
    status, j = net.http_json(url, min_interval=1.0)
    if status == 200 and isinstance(j, dict) and j.get("status") in ("ok", "warning"):
        return j.get(ip)
    if isinstance(j, dict) and j.get("status") == "denied":
        net.proxycheck_budget = 0
        net.warn("proxycheck.io refused further checks today (free limit reached).")
    return None


def stopforumspam(net, ip=None, email_addr=None):
    if ip:
        q = "ip=" + urllib.parse.quote(ip)
        field = "ip"
    else:
        q = "emailhash=" + hashlib.md5(email_addr.lower().encode()).hexdigest()
        field = "emailhash"
    status, j = net.http_json("https://api.stopforumspam.org/api?json&" + q, min_interval=0.5)
    if status == 200 and isinstance(j, dict) and j.get("success"):
        return j.get(field)
    return None


def abuseipdb(net, ip):
    key = net.keys.get("ABUSEIPDB_API_KEY")
    if not key:
        return None
    status, j = net.http_json("https://api.abuseipdb.com/api/v2/check?maxAgeInDays=365&ipAddress="
                              + urllib.parse.quote(ip), headers={"Key": key})
    if status == 200 and isinstance(j, dict):
        return j.get("data")
    net.warn("AbuseIPDB lookup failed (HTTP %s); check the key in api_keys.txt." % status)
    return None


def ipqs_ip(net, ip):
    key = net.keys.get("IPQS_API_KEY")
    if not key:
        return None
    status, j = net.http_json("https://ipqualityscore.com/api/json/ip/%s/%s?strictness=1"
                              % (key, urllib.parse.quote(ip)))
    if status == 200 and isinstance(j, dict) and j.get("success"):
        return j
    net.warn("IPQualityScore IP lookup failed; check the key in api_keys.txt.")
    return None


def ipqs_email(net, addr):
    key = net.keys.get("IPQS_API_KEY")
    if not key:
        return None
    status, j = net.http_json("https://ipqualityscore.com/api/json/email/%s/%s"
                              % (key, urllib.parse.quote(addr)))
    if status == 200 and isinstance(j, dict) and j.get("success"):
        return j
    return None


def run_traceroute(ip):
    v6 = ":" in ip
    if os.name == "nt":
        cmd = ["tracert", "-d", "-h", "30", "-w", "800"] + (["-6"] if v6 else []) + [ip]
    else:
        cmd = ["traceroute6" if v6 else "traceroute", "-n", "-m", "30", "-w", "1", "-q", "1", ip]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        text = (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return None, "traceroute program not found (%s)" % cmd[0]
    except subprocess.TimeoutExpired:
        return None, "traceroute timed out"
    hops = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        ips = extract_ips(m.group(2))
        hops.append((int(m.group(1)), ips[0] if ips else None))
    return hops, text


# ----------------------------------------------------------------------------------------------
# Reading and parsing headers
# ----------------------------------------------------------------------------------------------
def read_text(path):
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "replace")


PREFERRED_START = re.compile(r"^(Delivered-To|Received|Return-Path|ARC-Seal|X-Received|"
                             r"Authentication-Results|Received-SPF|DKIM-Signature):", re.I | re.M)
ANY_START = re.compile(r"^(From|To|Subject|Date|Message-ID|MIME-Version|Reply-To|Sender|"
                       r"Content-Type|X-[A-Za-z0-9-]+):", re.I | re.M)


def message_from_start(text):
    """The text from the first header line on (drops summaries pasted above the header)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    m = PREFERRED_START.search(text) or ANY_START.search(text)
    return text[m.start():] if m else text


def extract_header_block(text):
    return re.split(r"\n[ \t]*\n", message_from_start(text), maxsplit=1)[0] + "\n"


def split_comments(s):
    """Separate RFC 5322 (parenthesised) comments from the main text of a Received header."""
    main, comments, cur, depth = [], [], [], 0
    for ch in s:
        if ch == "(":
            if depth == 0:
                cur = []
                main.append(" \x00%d\x00 " % len(comments))
            else:
                cur.append(ch)
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
            if depth == 0:
                comments.append("".join(cur))
            else:
                cur.append(ch)
        elif depth > 0:
            cur.append(ch)
        else:
            main.append(ch)
    if depth > 0:
        comments.append("".join(cur))
    return "".join(main), comments


HOSTNAME_RE = re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\.?$")


def parse_received(raw):
    v = unfold(raw).strip()
    date, body = None, v
    if ";" in v:
        b, tail = v.rsplit(";", 1)
        d = parse_date(tail.strip())
        if d is not None:
            date, body = d, b
    main, comments = split_comments(body)
    clauses, current = {}, None
    for tok in main.split():
        m = re.fullmatch(r"\x00(\d+)\x00", tok)
        if m:
            if current:
                clauses[current]["comments"].append(comments[int(m.group(1))])
            continue
        low = tok.lower()
        if low in ("from", "by", "via", "with", "id", "for") and low not in clauses:
            current = low
            clauses[current] = {"words": [], "comments": []}
            continue
        if current:
            clauses[current]["words"].append(tok)
    fr, by = clauses.get("from"), clauses.get("by")
    from_text = " ".join((fr["words"] + fr["comments"]) if fr else [])
    names = []
    if fr:
        for w in fr["words"][:1] + " ".join(fr["comments"]).replace("[", " ").replace("]", " ").split():
            w = w.strip(";,")
            if w.lower().startswith("helo="):
                w = w[5:]
            if HOSTNAME_RE.match(w) and not norm_ip(w.strip(".")):
                names.append(w.strip(".").lower())
    helo = fr["words"][0] if fr and fr["words"] else ""
    hm = re.search(r"helo=([^\s)\]]+)", from_text, re.I)
    if hm:
        helo = hm.group(1)
    return {
        "raw": v,
        "helo": helo.strip("[]"),
        "from_names": list(dict.fromkeys(names)),
        "from_unknown": "unknown" in from_text.lower(),
        "from_ips": extract_ips(from_text),
        "by_host": (by["words"][0] if by and by["words"] else "").strip(".").lower(),
        "with": " ".join(clauses["with"]["words"]) if "with" in clauses else "",
        "date": date,
    }


def provider_by_name(names):
    for n in names:
        s = domain_match(n, PROVIDER_SUFFIXES)
        if s:
            return s
    return None


def provider_by_ip(ip):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in PROVIDER_NETS)


def is_submission(proto):
    p = proto.upper()
    return bool(re.search(r"\b(E?SMTPS?A|ESMTPSA|LMTPSA|HTTPS?|HTTPREST|ASMTP|ESMTPA)\b", p))


# ----------------------------------------------------------------------------------------------
# Message-text clues. Providers strip the sender's IP from the header but not from what the
# sender typed, nor from the reply line their mail program writes.
# ----------------------------------------------------------------------------------------------
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<![\w+])\+\s?(\d[\d\s().-]{6,18}\d)")
AU_MOBILE_RE = re.compile(r"(?<![\d+])\(?04\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{3}(?!\d)")
WHATSAPP_RE = re.compile(r"(?:wa\.me/|api\.whatsapp\.com/send/?\?phone=)\+?(\d{7,15})", re.I)
DEVICE_RE = re.compile(r"(sent from my [\w\s-]{2,30}|get outlook for (?:ios|android)|"
                       r"sent from (?:yahoo mail|mail for windows|outlook for)[^\n]{0,30})", re.I)
URL_HOST_RE = re.compile(r"https?://([^/\s\"'<>)\]]+)", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at",
              "tiny.cc", "ow.ly", "rebrand.ly", "s.id", "goo.gl", "buff.ly", "t.ly", "lnkd.in"}
MESSAGING_LINKS = {"wa.me": "WhatsApp", "api.whatsapp.com": "WhatsApp", "chat.whatsapp.com": "WhatsApp",
                   "t.me": "Telegram", "telegram.me": "Telegram", "signal.me": "Signal"}
BENIGN_LINK_DOMAINS = {"google.com", "gmail.com", "outlook.com", "live.com", "microsoft.com",
                       "office.com", "apple.com", "icloud.com", "yahoo.com", "aka.ms",
                       "w3.org", "schemas.microsoft.com", "googleusercontent.com", "gstatic.com"}

# International dialling codes (ITU-T E.164 assignments) for the countries most often seen.
PHONE_CODES = {
    "1": "United States or Canada", "7": "Russia or Kazakhstan", "20": "Egypt",
    "27": "South Africa", "30": "Greece", "31": "Netherlands", "32": "Belgium", "33": "France",
    "34": "Spain", "36": "Hungary", "39": "Italy", "40": "Romania", "41": "Switzerland",
    "43": "Austria", "44": "United Kingdom", "45": "Denmark", "46": "Sweden", "47": "Norway",
    "48": "Poland", "49": "Germany", "51": "Peru", "52": "Mexico", "54": "Argentina",
    "55": "Brazil", "56": "Chile", "57": "Colombia", "58": "Venezuela", "60": "Malaysia",
    "61": "Australia", "62": "Indonesia", "63": "Philippines", "64": "New Zealand",
    "65": "Singapore", "66": "Thailand", "81": "Japan", "82": "South Korea", "84": "Vietnam",
    "86": "China", "90": "Turkey", "91": "India", "92": "Pakistan", "93": "Afghanistan",
    "94": "Sri Lanka", "95": "Myanmar", "98": "Iran", "212": "Morocco", "213": "Algeria",
    "216": "Tunisia", "218": "Libya", "220": "Gambia", "221": "Senegal", "225": "Cote d'Ivoire",
    "226": "Burkina Faso", "228": "Togo", "229": "Benin", "231": "Liberia", "232": "Sierra Leone",
    "233": "Ghana", "234": "Nigeria", "237": "Cameroon", "250": "Rwanda", "251": "Ethiopia",
    "254": "Kenya", "255": "Tanzania", "256": "Uganda", "260": "Zambia", "263": "Zimbabwe",
    "351": "Portugal", "353": "Ireland", "380": "Ukraine", "852": "Hong Kong", "855": "Cambodia",
    "880": "Bangladesh", "886": "Taiwan", "961": "Lebanon", "962": "Jordan", "964": "Iraq",
    "966": "Saudi Arabia", "971": "United Arab Emirates", "972": "Israel", "977": "Nepal",
    "998": "Uzbekistan", "675": "Papua New Guinea", "679": "Fiji",
}

# Words that end a reply line ("On <date>, <name> wrote:") in common mail-program languages.
ATTRIB_WORDS = [
    ("a écrit", "French"), ("escribió", "Spanish"), ("schrieb", "German"),
    ("escreveu", "Portuguese"), ("ha scritto", "Italian"), ("schreef", "Dutch"),
    ("написала", "Russian"), ("написал", "Russian"), ("menulis", "Indonesian or Malay"),
    ("yazdı", "Turkish"), ("napisał", "Polish"), ("skrev", "Scandinavian"), ("写道", "Chinese"),
    ("書きました", "Japanese"), ("작성", "Korean"), ("كتب", "Arabic"), ("đã viết", "Vietnamese"),
    ("wrote", "English"),
]
ATTRIB_START = re.compile(r"^\s*(on|le|el|am|em|il|op|в|pada|w dniu|den|tarihinde|vào)\b", re.I)
OUTLOOK_FROM = re.compile(r"^\s*\**\s*(from|de|von|da|от|van|od|kimden|från|fra)\s*\**\s*:", re.I)
OUTLOOK_SENT = re.compile(r"^\s*\**\s*(sent|date|envoyé|gesendet|enviado|fecha|inviato|data|"
                          r"отправлено|verzonden|wysłano|gönderildi|datum|tarih)\s*\**\s*:\s*(.+)$", re.I)
OUTLOOK_SENT_LANG = {"sent": "English", "date": "English", "envoyé": "French", "gesendet": "German",
                     "enviado": "Spanish or Portuguese", "fecha": "Spanish", "inviato": "Italian",
                     "data": "Italian or Portuguese", "отправлено": "Russian", "verzonden": "Dutch",
                     "wysłano": "Polish", "gönderildi": "Turkish", "datum": "German or Dutch",
                     "tarih": "Turkish"}
# ISO 639 codes for the language names above, to test them against the tested country's languages.
ATTRIB_LANG_CODES = {
    "English": {"en"}, "French": {"fr"}, "Spanish": {"es"}, "German": {"de"}, "Portuguese": {"pt"},
    "Italian": {"it"}, "Dutch": {"nl"}, "Russian": {"ru"}, "Indonesian or Malay": {"id", "ms"},
    "Turkish": {"tr"}, "Polish": {"pl"}, "Scandinavian": {"sv", "da", "nb", "nn", "no"},
    "Chinese": {"zh"}, "Japanese": {"ja"}, "Korean": {"ko"}, "Arabic": {"ar"}, "Vietnamese": {"vi"},
    "Spanish or Portuguese": {"es", "pt"}, "Italian or Portuguese": {"it", "pt"},
    "German or Dutch": {"de", "nl"},
}
HTML_QUOTE_MARKERS = ['class="gmail_quote', "id=\"divrplyfwdmsg\"", 'id="appendonsend"', "<blockquote",
                      'class="yahoo_quoted', 'id="mail-editor-reference-message-container"',
                      "-----original message-----"]
MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}


def html_to_text(h):
    h = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", h)
    h = re.sub(r"(?is)<blockquote\b.*?</blockquote>", "\n> [quoted text]\n", h)
    h = re.sub(r"(?i)<br\s*/?>|</(p|div|tr|li|h\d)>", "\n", h)
    h = re.sub(r"(?s)<[^>]+>", " ", h)
    return htmllib.unescape(h)


def cut_html_quote(h):
    """The part of an HTML body that precedes the quoted earlier message."""
    low = h.lower()
    idx = [low.find(m) for m in HTML_QUOTE_MARKERS if low.find(m) >= 0]
    return h[:min(idx)] if idx else h


def split_quote(text):
    """Split plain text into (sender's own text, reply-line text, reply-line language)."""
    lines = text.replace("\r\n", "\n").split("\n")
    for i, line in enumerate(lines):
        s = line.strip()
        if ATTRIB_START.match(s):
            window = " ".join(x.strip() for x in lines[i:i + 3])
            low = window.lower()
            for word, lang in ATTRIB_WORDS:
                k = low.find(word)
                if 0 < k < 300:
                    return "\n".join(lines[:i]), window[:k], lang
        if OUTLOOK_FROM.match(s):
            for j in range(i + 1, min(i + 5, len(lines))):
                m = OUTLOOK_SENT.match(lines[j].strip())
                if m:
                    return "\n".join(lines[:i]), m.group(2), OUTLOOK_SENT_LANG.get(m.group(1).lower(), "")
        if s.startswith(">") or s.lower().startswith("-----original message"):
            return "\n".join(lines[:i]), "", ""
    return text, "", ""


def loose_datetimes(s):
    """Candidate local date-times written in a reply line, in any common English format.
    Numeric dates such as 10/11/2026 give two candidates (day-month and month-day)."""
    s = s.lower()
    tm = re.search(r"(?<!\d)(\d{1,2}):(\d{2})(?::\d{2})?\s*(a\.?\s?m\.?|p\.?\s?m\.?)?", s)
    if not tm:
        return []
    hh, mm = int(tm.group(1)), int(tm.group(2))
    ap = (tm.group(3) or "").replace(".", "").replace(" ", "")
    if ap == "pm" and hh < 12:
        hh += 12
    if ap == "am" and hh == 12:
        hh = 0
    if hh > 23 or mm > 59:
        return []
    rest = s[:tm.start()] + " " + s[tm.end():]
    cands = []
    iso = re.search(r"\b(20\d{2})[-/.](\d{1,2})[-/.](\d{1,2})\b", rest)
    num = re.search(r"\b(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})\b", rest)
    if iso:
        cands.append((int(iso.group(1)), int(iso.group(2)), int(iso.group(3))))
    elif num:
        a, b, y = int(num.group(1)), int(num.group(2)), int(num.group(3))
        y = y + 2000 if y < 100 else y
        cands += [(y, b, a), (y, a, b)]
    else:
        mo = re.search(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?", rest)
        yr = re.search(r"\b(20\d{2})\b", rest)
        if mo and yr:
            rest2 = rest[:yr.start()] + " " + rest[yr.end():]
            dm = re.search(r"\b(\d{1,2})(?:st|nd|rd|th)?\b", rest2)
            if dm:
                cands.append((int(yr.group(1)), MONTHS[mo.group(1)[:3]], int(dm.group(1))))
    out = []
    for y, mo_, d in cands:
        try:
            out.append(dt.datetime(y, mo_, d, hh, mm))
        except ValueError:
            pass
    return list(dict.fromkeys(out))


def infer_offset(candidates, original_utc):
    """UTC offset (min) of the replier's display clock.

    Unconventional method (no published source known to the author): the reply line shows the
    quoted message's send time converted to the replier's display timezone, so
    offset = shown local time - true UTC send time. Shown times drop the seconds, so the true
    offset lies within 1 min above the difference; offsets are multiples of 15 min. A candidate
    is accepted only if it lands within 2 min of a 15-min multiple between -12 h and +14 h, and
    only if exactly one candidate does."""
    ref = original_utc.astimezone(dt.timezone.utc).replace(tzinfo=None)
    good = set()
    for c in candidates:
        diff = (c - ref).total_seconds() / 60.0
        rounded = 15 * round(diff / 15.0)
        if abs(diff - rounded) <= 2 and -720 <= rounded <= 840:
            good.add(int(rounded))
    return good.pop() if len(good) == 1 else None


def norm_msgid(s):
    return s.strip().strip("<>").strip().lower()


def analyse_body(res, full_text, exclude_addrs, exclude_domains):
    """Collect clues from the message text. `exclude_*` hold the recipient's own addresses and
    domains, which must not be mistaken for the sender's."""
    try:
        msg = email.message_from_string(full_text, policy=email.policy.default)
    except Exception:
        return
    plains, htmls, charsets = [], [], set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        cs = part.get_content_charset()
        if cs:
            charsets.add(cs.lower())
        ct = part.get_content_type()
        if ct not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            raw = part.get_payload(decode=True) or b""
            try:
                content = raw.decode(cs or "utf-8", "replace")
            except LookupError:
                content = raw.decode("utf-8", "replace")
        if isinstance(content, str) and content.strip():
            (plains if ct == "text/plain" else htmls).append(content)
    res["body_charsets"] = sorted(charsets)
    if not plains and not htmls:
        return
    res["has_body"] = True
    own_html = " ".join(cut_html_quote(h) for h in htmls)
    res["html_langs"] = sorted({x.lower().replace("_", "-") for x in re.findall(
        r"""\blang\s*=\s*["']?([A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})?)""", own_html)})
    text = plains[0] if plains else html_to_text(htmls[0])
    own, attrib, attrib_lang = split_quote(text)
    res["attribution"] = re.sub(r"\s+", " ", attrib).strip()
    res["attribution_lang"] = attrib_lang
    res["attribution_times"] = loose_datetimes(attrib) if attrib else []
    if attrib_lang and attrib_lang != "English" and TARGET.languages \
            and not (ATTRIB_LANG_CODES.get(attrib_lang, set()) & TARGET.languages):
        add(res, "moderate", "Location", "Sender's mail program writes reply lines in %s" % attrib_lang,
            "The line that introduces the quoted email ('%s...') is written by the mail program in "
            "the account's language, so the account is set to %s." % (res["attribution"][:60], attrib_lang))
        au(res, "against", "Reply line written in %s" % attrib_lang)
    scan = own + "\n" + own_html

    phones = []
    for m in PHONE_RE.finditer(own):
        digits = re.sub(r"\D", "", m.group(1))
        if 8 <= len(digits) <= 15:
            phones.append(digits)
    phones += WHATSAPP_RE.findall(scan)
    phones = list(dict.fromkeys(phones))
    res["phones"] = phones
    for p in phones:
        if p.startswith(TARGET.dials):
            au(res, "for", "The sender gives a phone number with the dialling code of %s (+%s)" % (TARGET.name, p))
            continue
        country = None
        for n in (3, 2, 1):
            if p[:n] in PHONE_CODES:
                country = PHONE_CODES[p[:n]]
                break
        if country:
            add(res, "moderate", "Location", "The sender gives a %s phone number (+%s)" % (country, p),
                "People give their own number. A foreign number can belong to a recent migrant or "
                "a traveller, but it contradicts a claim to be in %s unless explained." % TARGET.name)
            au(res, "against", "The sender gives a %s phone number" % country)
    if TARGET.code == "AU" and AU_MOBILE_RE.search(own):
        au(res, "for", "The sender gives an Australian mobile number (04xx format)")

    hosts = []
    for h in URL_HOST_RE.findall(scan):
        h = h.lower().split(":")[0].strip(".")
        if h.startswith("www."):
            h = h[4:]
        if h and h not in hosts:
            hosts.append(h)
    link_domains = []
    for h in hosts:
        if domain_match(h, MESSAGING_LINKS):
            add(res, "weak", "Sender behaviour", "Message asks to continue on %s (%s)" % (MESSAGING_LINKS[domain_match(h, MESSAGING_LINKS)], h),
                "Moving a conversation to a messaging app is a common step in scams; it also "
                "happens innocently.")
        elif domain_match(h, SHORTENERS):
            add(res, "weak", "Sender behaviour", "Message contains a shortened link (%s)" % h,
                "Shortened links hide their real destination.")
        elif not domain_match(h, BENIGN_LINK_DOMAINS) and reg_domain(h) not in exclude_domains:
            link_domains.append(h)
    res["link_domains"] = link_domains[:10]

    given = []
    for a in EMAIL_RE.findall(own):
        a = a.lower().strip(".")
        if a not in exclude_addrs and a not in [x for _, x in res.get("sender_addresses", [])] \
                and reg_domain(addr_domain(a)) not in exclude_domains and a not in given:
            given.append(a)
    res["body_emails"] = given
    if given:
        add(res, "weak", "Sender behaviour", "Message text gives another email address (%s)" % ", ".join(given),
            "Asking to be contacted at a second address is a way to keep one identity per sign-up "
            "while using a shared inbox; it is also ordinary for people with work and home addresses.")
    dm = DEVICE_RE.search(own)
    res["device"] = dm.group(1).strip() if dm else ""


# ----------------------------------------------------------------------------------------------
# Per-email analysis, header-only part
# ----------------------------------------------------------------------------------------------
def add(res, severity, category, title, detail=""):
    res["findings"].append({"severity": severity, "category": category, "title": title,
                            "detail": detail})


def au(res, direction, text):
    res["au"].append((direction, text))


def analyse_offline(path, net):
    res = {"file": path, "file_name": os.path.basename(path), "findings": [], "au": [],
           "notes": [], "ips": {}, "not_header": False}
    text = message_from_start(read_text(path))
    block = extract_header_block(text)
    msg = HeaderParser(policy=email.policy.compat32).parsestr(block, headersonly=True)

    def get(name):
        v = msg.get(name)
        return unfold(v).strip() if v else ""

    def get_all(name):
        return [unfold(v).strip() for v in (msg.get_all(name) or [])]

    received_raw = msg.get_all("Received") or []
    if not received_raw and not msg.get("From"):
        res["not_header"] = True
        res["notes"].append("No 'Received' or 'From' lines found: this file does not look like an "
                            "email header. Export the full header (see README) and try again.")
        return res

    res["subject"] = decode_mime(get("Subject"))
    res["date_raw"] = get("Date")
    res["message_id"] = get("Message-ID")
    froms = email.utils.getaddresses(get_all("From"))
    res["from_name"] = decode_mime(froms[0][0]) if froms else ""
    res["from_addr"] = froms[0][1].strip().lower() if froms and froms[0][1] else ""
    reply = [a.lower() for _, a in email.utils.getaddresses(get_all("Reply-To")) if "@" in a]
    res["reply_to"] = reply
    rp = [a.lower() for _, a in email.utils.getaddresses(get_all("Return-Path")) if "@" in a]
    res["return_path"] = rp[0] if rp else ""
    sender = [a.lower() for _, a in email.utils.getaddresses(get_all("Sender")) if "@" in a]
    res["sender_hdr"] = sender[0] if sender else ""
    recipients = [a.lower() for _, a in email.utils.getaddresses(
        get_all("To") + get_all("Delivered-To") + get_all("X-Original-To") + get_all("Envelope-To"))
        if "@" in a]
    recipient_domains = {reg_domain(addr_domain(a)) for a in recipients}
    res["mailer"] = get("X-Mailer") or get("User-Agent")

    # ---- Structural integrity --------------------------------------------------------------
    if len(get_all("From")) > 1:
        add(res, "strong", "Header integrity", "More than one From line",
            "A real mail program writes exactly one From line. Two or more usually means the "
            "header was edited or forged to show you a different sender.")
    if not res["from_addr"]:
        add(res, "moderate", "Header integrity", "No usable From address")
    if not res["message_id"]:
        add(res, "moderate", "Header integrity", "No Message-ID",
            "Every normal mail program and provider adds a Message-ID. Its absence suggests a "
            "script or a hand-built message.")
    if not res["date_raw"]:
        add(res, "moderate", "Header integrity", "No Date line")
    if not received_raw:
        add(res, "moderate", "Header integrity", "No Received lines",
            "The file has no routing lines, so the route and sender IP cannot be checked. "
            "The header may be incomplete: export the full original header.")

    # ---- Addresses ----------------------------------------------------------------------------
    disposable = net.disposable()
    sender_side = []
    for role, addr in [("From", res["from_addr"])] + [("Reply-To", a) for a in reply] + \
            ([("Sender", res["sender_hdr"])] if res["sender_hdr"] else []):
        if addr and addr not in [a for _, a in sender_side]:
            sender_side.append((role, addr))
    res["sender_addresses"] = sender_side

    for role, addr in sender_side:
        address_checks_offline(res, disposable, role, addr)

    # ---- Message text (present only when the whole email was saved) --------------------------
    res["reply_ids"] = [norm_msgid(x) for x in re.findall(r"<[^>]+>", get("In-Reply-To"))] + \
        [norm_msgid(x) for x in reversed(re.findall(r"<[^>]+>", get("References")))]
    analyse_body(res, text, set(recipients), recipient_domains)

    # Display-name tricks
    fn = res["from_name"]
    if fn:
        inner = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", fn)
        if inner and any(x.lower() != res["from_addr"] for x in inner):
            add(res, "moderate", "Identity", "Display name contains a different email address",
                "The name shown is '%s' but the real address is %s. This hides the true sender "
                "in mail programs that show only the name." % (fn, res["from_addr"]))
        sc = scripts_in(fn)
        if len(sc & {"LATIN", "CYRILLIC", "GREEK"}) > 1:
            add(res, "moderate", "Identity", "Display name mixes alphabets (%s)" % ", ".join(sorted(sc)))
    return analyse_offline_rest(res, msg, get, get_all, block, reply, recipient_domains, received_raw)


def address_checks_offline(res, disposable, role, addr):
    """Checks on one address that need no internet access."""
    dom = addr_domain(addr)
    local = addr.split("@")[0]
    if domain_match(dom, disposable):
        add(res, "strong", "Anonymisation", "%s address uses a disposable-mail service (%s)" % (role, dom),
            "Disposable addresses exist for a few minutes or hours and are made to avoid being "
            "traced. Genuine correspondents rarely use them.")
    alias = domain_match(dom, ALIAS_FORWARDERS)
    if alias:
        add(res, "moderate", "Anonymisation",
            "%s address is a forwarding alias (%s)" % (role, ALIAS_FORWARDERS[alias]),
            "Alias services hide the real mailbox. Privacy-minded people use them, but so do "
            "people who create many identities.")
    if domain_match(dom, PRIVACY_MAIL):
        add(res, "weak", "Anonymisation", "%s address is on an anonymity-focused provider (%s)" % (role, dom),
            "These providers strip the sender's IP address from the header and ask for no "
            "identity at sign-up. Many legitimate users choose them for privacy.")
    if "xn--" in dom:
        add(res, "moderate", "Identity", "%s domain uses punycode (%s)" % (role, dom),
            "Punycode encodes non-Latin letters. It is used to make look-alike domains.")
    sc = scripts_in(local + dom)
    if len(sc & {"LATIN", "CYRILLIC", "GREEK"}) > 1:
        add(res, "moderate", "Identity", "%s address mixes alphabets (%s)" % (role, ", ".join(sorted(sc))),
            "Mixing Latin with Cyrillic or Greek letters makes an address look like another one.")
    tld = dom.rsplit(".", 1)[-1]
    if TARGET.code == "AU" and (dom.endswith(".au") or dom in AU_ISP_MAIL_DOMAINS):
        au(res, "for", "%s address is on an Australian domain (%s). Note: anyone can get an "
                       "address at an Australian ISP's mail service only by being its customer, "
                       "but the address may be old." % (role, dom))
    elif TARGET.code != "AU" and tld == TARGET.tld and tld not in GENERIC_CCTLDS:
        au(res, "for", "%s address is on the .%s country domain of %s (%s)" % (role, tld, TARGET.name, dom))
    elif len(tld) == 2 and tld not in GENERIC_CCTLDS:
        add(res, "weak", "Location", "%s address is on a country domain outside %s (.%s)" % (role, TARGET.name, tld))
        au(res, "against", "%s address is on the .%s country domain" % (role, tld))
    m = re.search(r"(\d+)$", local)
    if m and len(m.group(1)) >= 4:
        add(res, "info", "Sender address", "%s local part ends in %d digits (%s)" % (role, len(m.group(1)), addr),
            "Common in mass-created accounts, but also in ordinary addresses (birth years etc.).")
    if len(local) >= 12 and shannon_bits(local) > 3.6 and re.search(r"\d", local) \
            and not re.search(r"[aeiou]{1}[a-z]{0,2}[aeiou]", local):
        add(res, "weak", "Sender address", "%s local part looks machine-generated (%s)" % (role, addr))


def analyse_offline_rest(res, msg, get, get_all, block, reply, recipient_domains, received_raw):
    """Header checks that follow the address checks (split out so the address checks can be
    reused for form submissions)."""
    # Reply-To diversion
    fdom = addr_domain(res["from_addr"])
    for r in reply:
        if r == res["from_addr"]:
            continue
        rdom = addr_domain(r)
        if canonical_mailbox(r) == canonical_mailbox(res["from_addr"]):
            continue
        if reg_domain(rdom) != reg_domain(fdom):
            sev = "moderate"
            add(res, sev, "Identity", "Reply-To sends your answers to a different domain (%s)" % r,
                "The message is from %s but replies go to %s. Diverting replies to another account "
                "is a classic scam pattern; mailing lists and some businesses do it legitimately." % (res["from_addr"], r))
        else:
            add(res, "weak", "Identity", "Reply-To is a different mailbox on the same domain (%s)" % r)

    if res["return_path"] and res["from_addr"]:
        rpd = reg_domain(addr_domain(res["return_path"]))
        if rpd != reg_domain(fdom) and not domain_match(addr_domain(res["return_path"]), PROVIDER_SUFFIXES):
            add(res, "weak", "Identity", "Bounce address (Return-Path) is on another domain (%s)" % res["return_path"],
                "Normal for newsletters sent through a mailing service; unusual for a person.")

    # ---- Message-ID ----------------------------------------------------------------------------
    mid_host = ""
    m = re.search(r"@([^>\s]+)>?", res["message_id"])
    if m:
        mid_host = m.group(1).lower().strip(".")
    res["mid_host"] = mid_host
    if mid_host and fdom:
        related = reg_domain(mid_host) == reg_domain(fdom) or domain_match(mid_host, PROVIDER_SUFFIXES)
        if not related and mid_host not in ("localhost", "localhost.localdomain"):
            add(res, "weak", "Header integrity",
                "Message-ID was made by a different system (%s) than the From domain (%s)" % (mid_host, fdom),
                "The program that composed the message is not the From domain's own mail system. "
                "Common with desktop mail programs and mailing services; also seen with spam scripts.")
        if mid_host.startswith("localhost"):
            add(res, "weak", "Header integrity", "Message-ID names 'localhost'",
                "The message was composed by a program running on a personal machine or a script, "
                "not by the provider's web mail.")
    rm = re.search(r"\.([a-z]{3})prd\d+\.prod\.outlook\.com", mid_host)
    if rm and rm.group(1) in MS_REGIONS:
        region, cc = MS_REGIONS[rm.group(1)]
        res["ms_region"] = region
        if cc == TARGET.code:
            au(res, "for", "The sender's Microsoft mailbox is hosted in %s (Message-ID region "
                           "'%sprd'). Microsoft places business mailboxes by the organisation's "
                           "country; for personal Outlook.com accounts the link is weaker." % (region, rm.group(1)))
        else:
            au(res, "neutral" if cc is None else "against",
               "The sender's Microsoft mailbox is hosted in %s (Message-ID region '%sprd'). Hosting "
               "region follows the account's sign-up country for business accounts; for personal "
               "Outlook.com accounts it is a weak hint only." % (region, rm.group(1)))
            if cc is not None:
                add(res, "weak", "Location", "Sender's Microsoft mailbox is hosted in %s" % region)

    # ---- Date and timezone -------------------------------------------------------------------
    d = parse_date(res["date_raw"])
    res["date"] = d
    off = tz_minutes(d)
    res["date_tz"] = fmt_offset(off) if off is not None else ""
    if d is not None and off is not None:
        assess_offset(res, off, d.date(), "Date line")

    # ---- Language and character-set clues from the message text ------------------------------
    res["_extra_langs"] = res.get("html_langs", [])
    res["_extra_charsets"] = res.get("body_charsets", [])
    return analyse_offline_route(res, msg, get, get_all, block, reply, recipient_domains, received_raw, d)


def assess_offset(res, off, day, source):
    """Judge one UTC offset (min), seen on local date `day`, against the tested country's
    timezones: hand-written rules for Australia, the IANA timezone database for other countries.
    `source` names where the offset came from, e.g. 'Date line'."""
    if off == 0:
        au(res, "neutral", "%s uses UTC (+0000). Many web-mail services write UTC whatever the "
                           "sender's location, so this says nothing." % source)
    elif TARGET.code != "AU":
        assess_offset_tzdb(res, off, day, source)
    elif off in AU_OFFSETS:
        name, others = AU_OFFSETS[off]
        dst = au_dst_in_effect(day)
        if off == 660 and dst is False:
            add(res, "moderate", "Location", "%s uses +1100 outside Australian daylight saving" % source,
                "On %s eastern Australia was on +1000, so no mainland Australian device would "
                "write +1100. Places on +1100 that day: %s." % (day, others.replace("also ", "")))
            au(res, "against", "%s: timezone +1100 on a date when no mainland Australian state uses it" % source)
        elif off == 630 and dst is False:
            add(res, "weak", "Location", "%s uses +1030 outside Australian daylight saving" % source,
                "Outside daylight saving only Lord Howe Island (about 400 residents) uses +1030.")
            au(res, "against", "%s: timezone +1030 in winter, used only on Lord Howe Island" % source)
        else:
            note = ""
            if off == 600 and dst:
                note = " On this date only Queensland used +1000."
            if off == 570 and dst:
                note = " On this date only the Northern Territory used +0930."
            elsewhere = ("Other places on this offset: %s." % others[5:]) if others.startswith("also ") \
                else "No other country uses it."
            au(res, "for", "%s timezone %s matches %s.%s %s" %
               (source, fmt_offset(off), name, note, elsewhere))
    else:
        add(res, "moderate", "Location", "%s timezone %s is not used anywhere in Australia" % (source, fmt_offset(off)),
            "The sending device or account was set to a non-Australian timezone. A traveller "
            "or a misconfigured clock can cause this, but it is a common give-away.")
        au(res, "against", "%s timezone %s is not an Australian timezone" % (source, fmt_offset(off)))


def assess_offset_tzdb(res, off, day, source):
    """assess_offset for countries other than Australia, from the IANA timezone database. A
    country missing from the database leaves the offset unjudged (Target.limits says so)."""
    if not zone_table().get(TARGET.code):
        return
    on_day, year = country_offsets(TARGET.code, day)
    if off in on_day:
        others = countries_on_offset(off, day, TARGET.code)
        if not others:
            elsewhere = "No other country uses it on this date."
        elif len(others) <= 8:
            elsewhere = "Other countries on this offset on this date: %s." % ", ".join(others)
        else:
            elsewhere = "Other countries on this offset on this date: %s and %d more." % (
                ", ".join(others[:8]), len(others) - 8)
        au(res, "for", "%s timezone %s matches %s on %s (%s). %s" %
           (source, fmt_offset(off), TARGET.name, day, ", ".join(sorted(on_day[off])), elsewhere))
    elif off in year:
        add(res, "moderate", "Location", "%s uses %s on a date when %s does not" % (source, fmt_offset(off), TARGET.name),
            "%s uses %s only at another time of year (daylight saving). On %s it used %s, so no "
            "device there would write %s." % (TARGET.name, fmt_offset(off), day,
                                              ", ".join(fmt_offset(o) for o in sorted(on_day)), fmt_offset(off)))
        au(res, "against", "%s: timezone %s on a date when %s does not use it" % (source, fmt_offset(off), TARGET.name))
    else:
        add(res, "moderate", "Location", "%s timezone %s is not used anywhere in %s" % (source, fmt_offset(off), TARGET.name),
            "The sending device or account was set to a timezone not used in %s. A traveller "
            "or a misconfigured clock can cause this, but it is a common give-away." % TARGET.name)
        au(res, "against", "%s timezone %s is not used in %s" % (source, fmt_offset(off), TARGET.name))


def analyse_offline_route(res, msg, get, get_all, block, reply, recipient_domains, received_raw, d):
    """Route, authentication, provider verdicts, software, language and character sets."""
    fdom = addr_domain(res["from_addr"])

    # ---- Received chain ---------------------------------------------------------------------------
    hops = [parse_received(r) for r in received_raw]
    hops.reverse()  # oldest first
    res["hops"] = hops
    boundary = None
    for i, h in enumerate(hops):
        if h["by_host"] and (domain_match(h["by_host"], INBOUND_GATEWAY_SUFFIXES)
                             or (recipient_domains and reg_domain(h["by_host"]) in recipient_domains)):
            if h["from_ips"] or h["from_names"]:
                boundary = i
                break
    res["boundary"] = boundary
    if received_raw and boundary is None:
        res["notes"].append("The hop where the message entered your mail system was not identified, "
                            "so all hops were treated as possibly sender-side.")
    sender_hops = hops if boundary is None else hops[:boundary + 1]

    # IP roles
    def role(ip, text, provider_hint=None):
        info = res["ips"].setdefault(ip, {"ip": ip, "roles": [], "provider": None, "client": False})
        if text not in info["roles"]:
            info["roles"].append(text)
        if provider_hint and not info["provider"]:
            info["provider"] = provider_hint
        return info

    for idx, h in enumerate(hops):
        side = "sender side" if (boundary is None or idx <= boundary) else "your side"
        for ip in h["from_ips"]:
            if not is_public(ip):
                continue
            prov = ("published %s range" % ("Google/Microsoft",)) if provider_by_ip(ip) else None
            pname = provider_by_name(h["from_names"] + ([h["helo"]] if h["helo"] else []))
            if pname and not prov:
                prov = "name claims %s (unverified)" % pname
            info = role(ip, "hop %d (%s)%s" % (idx + 1, side, ", handed to your mail system" if idx == boundary else ""), prov)
            if is_submission(h["with"]):
                info["client"] = True
    explicit = []
    for hn in EXPLICIT_IP_HEADERS:
        for v in get_all(hn):
            for ip in extract_ips(v):
                if is_public(ip):
                    info = role(ip, "stated in %s" % hn, "published Google/Microsoft range" if provider_by_ip(ip) else None)
                    info["client"] = True
                    explicit.append((ip, hn))

    # Microsoft 365 anti-spam verdict
    ff = get("X-Forefront-Antispam-Report") or get("X-Forefront-Antispam-Report-Untrusted")
    fields = dict(re.findall(r"([A-Z]+):([^;]*)", ff)) if ff else {}
    res["ms_report"] = fields
    if fields.get("CIP") and is_public(fields["CIP"]):
        info = role(norm_ip(fields["CIP"]) or fields["CIP"], "connected to Microsoft 365 (X-Forefront CIP)")
        info["ms_ctry"] = fields.get("CTRY", "")

    # Choose the sender IP: first explicit non-provider IP, else oldest non-provider sender-side hop
    sender_ip, how = None, ""
    for ip, hn in explicit:
        if not res["ips"][ip]["provider"] or "unverified" in res["ips"][ip]["provider"]:
            sender_ip, how = ip, "stated by the sender's mail service in %s" % hn
            break
    if not sender_ip:
        for idx, h in enumerate(sender_hops):
            for ip in h["from_ips"]:
                if is_public(ip) and not res["ips"][ip]["provider"]:
                    sender_ip = ip
                    how = ("recorded by your own mail system (trustworthy)" if idx == boundary
                           else "recorded by a server on the sender's side (could be forged)")
                    break
            if sender_ip:
                break
    res["sender_ip"] = sender_ip
    res["sender_ip_how"] = how
    if sender_ip:
        res["ips"][sender_ip]["is_sender"] = True
    else:
        res["notes"].append(
            "The sender's own IP address is not in this header. Large providers (Gmail, Outlook.com, "
            "Yahoo, iCloud, Proton) remove it. Location can then be judged only from the other clues "
            "below, or from the IP address your web form recorded.")

    # Hop timing and HELO checks
    prev = None
    for idx, h in enumerate(hops):
        if h["date"] is not None and prev is not None and prev["date"] is not None:
            try:
                delta = (h["date"] - prev["date"]).total_seconds()
            except TypeError:
                delta = None
            h["delay_s"] = delta
            if delta is not None and delta < -3600:
                add(res, "moderate", "Header integrity", "Hop %d is time-stamped %.1f h before the hop it follows" % (idx + 1, -delta / 3600),
                    "Mail cannot arrive before it was sent. A large backwards jump means a wrong "
                    "server clock or an inserted (forged) Received line.")
            elif delta is not None and delta < -300:
                add(res, "weak", "Header integrity", "Hop %d is time-stamped %.0f min before the hop it follows" % (idx + 1, -delta / 60),
                    "Usually a server clock error.")
        prev = h
        if (boundary is None or idx <= boundary) and h["from_ips"] and h["helo"]:
            nonprov = [ip for ip in h["from_ips"] if is_public(ip) and not res["ips"].get(ip, {}).get("provider")]
            if nonprov and GENERIC_HELO.match(h["helo"]) and not is_submission(h["with"]):
                add(res, "moderate", "Header integrity", "Hop %d server introduced itself as '%s'" % (idx + 1, h["helo"]),
                    "Real mail servers introduce themselves with their own host name. A default "
                    "computer name or bare IP from a machine delivering mail directly is typical "
                    "of infected home computers and spam scripts.")

    first_dates = [h["date"] for h in hops if h["date"] is not None]
    if d is not None and first_dates:
        try:
            gap = (first_dates[0] - d).total_seconds()
            if gap > 86400:
                add(res, "weak", "Header integrity", "Date line is %.1f days earlier than the first server time-stamp" % (gap / 86400),
                    "The message claims to have been written long before any server saw it: a "
                    "wrong clock, a re-sent draft, or a back-dated message.")
            elif gap < -900:
                add(res, "weak", "Header integrity", "Date line is %.0f min later than the first server time-stamp" % (-gap / 60),
                    "The sender's clock runs fast, or the Date line was edited.")
        except TypeError:
            pass

    # ---- Authentication results (the topmost header comes from your own system) -------------
    ar = get_all("Authentication-Results") or get_all("ARC-Authentication-Results")
    auth = {}
    if ar:
        for k, v in re.findall(r"\b(spf|dkim|dmarc|compauth|arc)\s*=\s*([a-z]+)", ar[0], re.I):
            auth.setdefault(k.lower(), v.lower())
        hf = re.search(r"header\.from=([^\s;]+)", ar[0], re.I)
        if hf:
            auth["header.from"] = hf.group(1).lower()
    rspf = get("Received-SPF")
    if rspf and "spf" not in auth:
        auth["spf"] = rspf.split()[0].lower() if rspf.split() else ""
    res["auth"] = auth
    if auth.get("dmarc") == "fail":
        add(res, "strong", "Identity", "DMARC failed: the From address is probably forged",
            "DMARC checks that the From domain authorised this message. A failure means someone "
            "other than the owner of %s sent it." % fdom)
    if auth.get("compauth") == "fail":
        add(res, "strong", "Identity", "Microsoft composite authentication failed (compauth=fail)",
            "Microsoft judged that the message did not really come from the From domain.")
    if auth.get("spf") in ("fail", "softfail"):
        add(res, "moderate", "Identity", "SPF %s: the sending server is not authorised by the domain" % auth["spf"],
            "SPF lists the servers allowed to send for a domain. Forwarded mail can also fail SPF.")
    if auth.get("dkim") == "fail":
        add(res, "moderate", "Identity", "DKIM signature failed",
            "The cryptographic signature does not match: the message was altered or forged.")
    elif auth.get("dkim") in ("none", None) and is_freemail(fdom) and ar:
        add(res, "weak", "Identity", "No DKIM signature from a large provider (%s)" % fdom,
            "Gmail, Outlook.com and Yahoo sign all their mail. An unsigned message claiming to "
            "be from them did not pass through them.")
    if auth.get("spf") == "pass" and auth.get("dkim") == "pass" and auth.get("dmarc") in ("pass", "bestguesspass"):
        res["notes"].append("SPF, DKIM and DMARC all passed: the message really came from the %s "
                            "account. That says nothing about who controls the account." % fdom)
    dkim_domains = re.findall(r"\bd=([^;\s]+)", " ".join(get_all("DKIM-Signature")))
    res["dkim_domains"] = sorted({x.lower() for x in dkim_domains})

    # Provider spam verdicts
    cat = fields.get("CAT", "").upper()
    if cat in ("PHSH", "HPHSH", "HPHISH", "SPOOF", "MALW", "UIMP", "DIMP", "GIMP"):
        add(res, "strong", "Provider verdict", "Microsoft classified this message as %s" % cat,
            "PHSH/HPHSH = phishing, SPOOF = spoofed sender, UIMP/DIMP/GIMP = impersonation, MALW = malware.")
    elif cat in ("SPM", "HSPM"):
        add(res, "moderate", "Provider verdict", "Microsoft classified this message as spam (%s)" % cat)
    elif cat == "BULK":
        add(res, "weak", "Provider verdict", "Microsoft classified this message as bulk mail")
    try:
        scl = int(fields.get("SCL", get("X-MS-Exchange-Organization-SCL") or "-99"))
    except ValueError:
        scl = -99
    if scl >= 9:
        add(res, "strong", "Provider verdict", "Microsoft spam confidence level %d (9 = high-confidence spam)" % scl)
    elif scl >= 5:
        add(res, "moderate", "Provider verdict", "Microsoft spam confidence level %d (5-6 = spam)" % scl)
    if fields.get("CTRY"):
        res["notes"].append("Microsoft located the server that connected to your mail system in %s "
                            "(X-Forefront CTRY). For Gmail/Outlook senders this is the provider's "
                            "server, not the person." % fields["CTRY"])
    if fields.get("LANG"):
        res["ms_lang"] = fields["LANG"]
    if get("X-Spam-Flag").upper().startswith("YES") or get("X-Spam-Status").lower().startswith("yes"):
        add(res, "moderate", "Provider verdict", "A spam filter marked this message as spam (X-Spam-Flag/Status)")

    # ---- Client software, language, character sets ----------------------------------------
    mailer = res["mailer"]
    if mailer:
        for pat, desc in SCRIPT_MAILERS:
            if re.search(pat, mailer, re.I):
                add(res, "moderate", "Sending software", "Sent with %s ('%s')" % (desc, mailer))
                break
    for hn in ("X-PHP-Originating-Script", "X-PHP-Script"):
        if get(hn):
            add(res, "moderate", "Sending software", "Sent by a PHP script on a web server (%s: %s)" % (hn, get(hn)),
                "Personal email is not sent by web-server scripts. This pattern is typical of form "
                "spam and of hacked websites used to send mail.")
    langs = []
    for hn in ("Content-Language", "Accept-Language", "X-Accept-Language"):
        for v in get_all(hn):
            langs += [x.strip().split(";")[0] for x in v.split(",") if x.strip()]
    if res.get("ms_lang"):
        langs.append(res["ms_lang"])
    langs += res.pop("_extra_langs", [])
    res["languages"] = sorted(set(l.lower() for l in langs if l))
    for tag in res["languages"]:
        parts = re.split(r"[-_]", tag)
        prim = parts[0]
        region = parts[1].upper() if len(parts) > 1 else ""
        # Plain English, en-US and en-GB are common software defaults everywhere, so they count
        # against no country.
        common_default = prim == "en" and region in ("", "US", "GB")
        if TARGET.languages and prim not in TARGET.languages and not common_default:
            add(res, "moderate", "Location", "Sender's mail program language is '%s'" % tag,
                "The program was set up in a language not used in %s (%s)." % (
                    TARGET.name, ", ".join(sorted(TARGET.languages))))
            au(res, "against", "Mail program language '%s'" % tag)
        elif region == TARGET.code:
            au(res, "for", "Mail program language is set for %s (%s)" % (TARGET.name, tag))
        elif region and region not in TARGET.default_regions:
            add(res, "weak", "Location", "Sender's mail program region is '%s'" % tag,
                "en-US and en-GB are common software defaults; other regional settings "
                "(here %s) point to that country." % region)
            au(res, "against", "Mail program regional setting '%s'" % tag)
    charsets = set(c.lower() for c in re.findall(r"=\?([^?*]+)[^?]*\?[QqBb]\?", block))
    charsets |= set(c.lower().strip('"') for c in re.findall(r'charset="?([^";\s]+)', block, re.I))
    charsets |= set(res.pop("_extra_charsets", []))
    res["charsets"] = sorted(charsets)
    for cs in charsets:
        for pat, lang, codes in LOCALE_CHARSETS:
            if re.match(pat, cs) and TARGET.languages and not (codes & TARGET.languages):
                add(res, "weak", "Location", "Header uses the %s character set (%s)" % (lang, cs),
                    "Mail programs pick a character set from the computer's regional settings.")
                au(res, "against", "%s character set (%s)" % (lang, cs))
    return res


# ----------------------------------------------------------------------------------------------
# Per-email analysis, network part
# ----------------------------------------------------------------------------------------------
def analyse_ip_online(net, info, geo):
    ip = info["ip"]
    info["geo"] = geo
    ptr = net.records(ipaddress.ip_address(ip).reverse_pointer, "PTR")
    info["ptr"] = [p.strip(".").lower() for p in ptr] if ptr else ([] if ptr is not None else None)
    info["fcrdns"] = None
    if info["ptr"]:
        fwd = (net.records(info["ptr"][0], "A") or []) + (net.records(info["ptr"][0], "AAAA") or [])
        info["fcrdns"] = any(norm_ip(x) == ip for x in fwd)
        pname = provider_by_name(info["ptr"])
        if info["fcrdns"] and pname:
            info["provider"] = "%s (verified by reverse DNS)" % pname
        elif info.get("provider", "") and "unverified" in (info.get("provider") or "") and not pname:
            info["provider"] = None
            info["fake_provider_name"] = True
    info["rdap"] = rdap_ip(net, ip)
    if info.get("provider") and not info.get("is_sender"):
        return
    info["dnsbl"] = net.dnsbl_ip(ip)
    if not info.get("is_sender"):
        return
    info["tor_list"] = ip in net.tor_exits()
    info["ipwho"] = ipwho(net, ip)
    info["proxycheck"] = proxycheck(net, ip)
    info["sfs"] = stopforumspam(net, ip=ip)
    info["abuseipdb"] = abuseipdb(net, ip)
    info["ipqs"] = ipqs_ip(net, ip)


def ip_findings(res, info, relay=False):
    """Turn the raw lookups for one IP into graded findings."""
    ip = info["ip"]
    out = []

    def f(sev, cat, title, detail=""):
        out.append((DOWNGRADE[sev] if relay else sev, cat, title, detail))

    if info.get("fake_provider_name"):
        f("moderate", "Header integrity",
          "Hop names a large mail provider but %s does not belong to it" % ip,
          "The Received line claims a provider's server name, but the IP's reverse DNS does not "
          "confirm it. Forged provider names are used to make a message look routine.")
    geo = info.get("geo") or {}
    dnsbl = info.get("dnsbl") or []
    listed = [d for d in dnsbl if d["listed"]]
    major = [d for d in listed if d["kind"] == "spamhaus"]
    for d in major:
        for c in d["codes"]:
            meaning, grade = SPAMHAUS_CODES.get(c, ("listed", "strong"))
            if grade == "pbl":
                if info.get("client"):
                    out.append(("info", "Reputation", "%s is a home/dynamic address (Spamhaus PBL)" % ip,
                                "Normal for a person sending from home or a phone."))
                else:
                    f("moderate", "Reputation", "%s delivered mail directly from a home/dynamic address (Spamhaus PBL)" % ip,
                      "Home connections are not supposed to deliver mail straight to other servers; "
                      "infected computers do.")
            else:
                f(grade, "Reputation", "%s is on Spamhaus: %s" % (ip, meaning))
    tor = info.get("tor_list") or any(d["kind"] == "tor" for d in listed)
    proxy_lists = [d for d in listed if d["kind"] == "proxy"]
    minor = [d for d in listed if d["kind"] == "minor"]
    if minor:
        names = ", ".join(d["list"] for d in minor)
        f("moderate" if len(minor) >= 2 else "weak", "Reputation",
          "%s is on %d spam/abuse blocklist(s): %s" % (ip, len(minor), names),
          "Smaller blocklists list addresses quickly and sometimes wrongly; several listings at "
          "once are more telling than one.")
    if proxy_lists:
        f("moderate", "Anonymisation", "%s is listed as an open proxy or abused VPN (%s)" % (ip, ", ".join(d["list"] for d in proxy_lists)))
    if tor:
        f("strong", "Anonymisation", "%s is a Tor exit node" % ip,
          "Tor hides the user's real location completely. Ordinary correspondents do not "
          "send email through Tor.")

    if info.get("is_sender"):
        pc = info.get("proxycheck") or {}
        ipq = info.get("ipqs") or {}
        ab = info.get("abuseipdb") or {}
        anon_sources = []
        if geo.get("proxy"):
            anon_sources.append("ip-api.com: proxy/VPN/Tor")
        if str(pc.get("proxy", "")).lower() == "yes":
            anon_sources.append("proxycheck.io: %s" % (pc.get("type") or "proxy"))
        if ipq.get("vpn") or ipq.get("proxy") or ipq.get("tor") or ipq.get("active_vpn"):
            anon_sources.append("IPQualityScore: " + ", ".join(k for k in ("vpn", "active_vpn", "proxy", "tor") if ipq.get(k)))
        if ab.get("isTor"):
            anon_sources.append("AbuseIPDB: Tor")
        if anon_sources:
            # Graded weak: a VPN alone is not evidence of fraud. Many ordinary users run one,
            # including young Australians who use VPNs to reach social media. Its real cost is
            # that it hides the person's location, which removes evidence rather than adding it.
            f("weak", "Anonymisation", "Sender IP %s is a VPN/proxy exit" % ip,
              "Flagged by " + "; ".join(anon_sources) + ". Many legitimate users run a VPN, so this "
              "alone is not a sign of fraud. The geolocation below is then the VPN's exit point, "
              "not the person, so the IP says nothing about where the person is.")
        info["anonymised"] = bool(anon_sources or tor or proxy_lists)
        hosting = geo.get("hosting") or str(pc.get("type", "")).lower() in ("hosting", "business")
        words = " ".join([geo.get("isp", ""), geo.get("org", ""), geo.get("asname", ""),
                          (info.get("rdap") or {}).get("name", ""), str(pc.get("provider", ""))]).lower()
        hit = [w for w in VPN_HOSTING_WORDS if re.search(r"\b" + re.escape(w) + r"\b", words)]
        if hosting and not info["anonymised"]:
            # Weak, not moderate: on a person's own device a data-centre address usually means an
            # unlisted VPN, which is graded weak above for the same reason.
            sev = "weak" if info.get("client") else ("info" if res.get("own_server") else "weak")
            f(sev, "Anonymisation", "Sender IP %s is in a data centre%s" % (ip, (" (" + ", ".join(hit[:3]) + ")") if hit else ""),
              "People send email from home, office or mobile connections. A data-centre address "
              "for the person's own device usually means a VPN or a rented server. Many legitimate "
              "users run a VPN, so this alone is not a sign of fraud.")
        elif hit and not info["anonymised"]:
            f("weak", "Anonymisation", "Sender network name suggests VPN or hosting (%s)" % ", ".join(hit[:3]))
        if geo.get("mobile"):
            out.append(("info", "Location", "Sender IP %s is on a mobile network" % ip,
                        "Mobile carriers share one IP among many customers, so matches with other "
                        "emails on this IP are weaker evidence."))
        sfs = info.get("sfs") or {}
        if sfs.get("appears"):
            conf = float(sfs.get("confidence") or 0)
            f("strong" if conf >= 50 else "moderate", "Reputation",
              "Sender IP %s is in the StopForumSpam database (%s reports, confidence %.0f%%, last %s)" %
              (ip, sfs.get("frequency"), conf, sfs.get("lastseen", "?")),
              "StopForumSpam collects IPs used for fake sign-ups on forums and websites, the same "
              "behaviour as fake sign-ups to a web form. Confidence runs 0-100%; higher is more certain.")
        if ab:
            score = ab.get("abuseConfidenceScore") or 0
            if score >= 75:
                f("strong", "Reputation", "AbuseIPDB abuse confidence %d%% for %s (%s reports)" % (score, ip, ab.get("totalReports")))
            elif score >= 25:
                f("moderate", "Reputation", "AbuseIPDB abuse confidence %d%% for %s" % (score, ip))
            elif ab.get("totalReports"):
                f("weak", "Reputation", "AbuseIPDB holds %s report(s) for %s (confidence %d%%)" % (ab.get("totalReports"), ip, score))
        if ipq:
            fs = ipq.get("fraud_score") or 0
            if fs >= 85:
                f("strong", "Reputation", "IPQualityScore fraud score %d for %s (0-100, higher is worse)" % (fs, ip))
            elif fs >= 75:
                f("moderate", "Reputation", "IPQualityScore fraud score %d for %s" % (fs, ip))
            if ipq.get("recent_abuse"):
                f("moderate", "Reputation", "IPQualityScore reports recent abuse from %s" % ip)
    for sev, cat, title, detail in out:
        add(res, sev, cat, title, detail)


def location_assessment(res, info):
    geo = info.get("geo") or {}
    sources = {}
    if geo.get("countryCode"):
        sources["ip-api.com"] = geo["countryCode"]
    w = info.get("ipwho") or {}
    if w.get("country_code"):
        sources["ipwho.is"] = w["country_code"]
    pc = info.get("proxycheck") or {}
    if pc.get("isocode"):
        sources["proxycheck.io"] = pc["isocode"]
    ab = info.get("abuseipdb") or {}
    if ab.get("countryCode"):
        sources["AbuseIPDB"] = ab["countryCode"]
    iq = info.get("ipqs") or {}
    if iq.get("country_code"):
        sources["IPQualityScore"] = iq["country_code"]
    if info.get("ms_ctry"):
        sources["Microsoft 365"] = info["ms_ctry"]
    if info.get("form_geo"):
        sources["web form"] = info["form_geo"]
    info["geo_sources"] = sources
    rd = (info.get("rdap") or {}).get("country")
    ip = info["ip"]
    if not sources:
        if rd:
            au(res, "neutral", "Sender IP %s is registered to an organisation in %s (no live "
                               "geolocation available)" % (ip, rd))
        return
    ccs = Counter(v.upper() for v in sources.values())
    top, n = ccs.most_common(1)[0]
    listing = ", ".join("%s=%s" % (k, v) for k, v in sources.items())
    where = "%s%s" % (geo.get("city", "") + ", " if geo.get("city") else "", geo.get("country", top))
    anon = info.get("anonymised")
    if not anon and info.get("client") and (
            geo.get("hosting") or str(pc.get("type", "")).lower() in ("hosting", "business")):
        # A data-centre address on the person's own device is almost always an unlisted VPN, so
        # its location is the VPN's, not the person's, exactly as for a flagged VPN.
        anon = True
    if TARGET.code not in ccs:
        if anon:
            # The VPN app chooses the exit country, often by default, so the exit's location is
            # not evidence about the person in either direction: graded info, clue neutral.
            add(res, "info", "Location", "VPN/proxy exit for sender IP %s is outside %s (%s)" % (ip, TARGET.name, where),
                "Sources: %s. The person's real location is hidden. VPN apps often pick an exit "
                "abroad by default, so this does not show the person is outside %s." % (listing, TARGET.name))
            au(res, "neutral", "Sender IP %s is a VPN/proxy exit in %s (%s); this hides the person's "
                               "location" % (ip, where, listing))
        else:
            add(res, "strong", "Location", "Sender IP %s is located outside %s: %s" % (ip, TARGET.name, where),
                "All %d geolocation source(s) agree it is not in %s (%s)." % (len(sources), TARGET.name, listing))
            au(res, "against", "Sender IP %s geolocates to %s (%s)" % (ip, where, listing))
    elif len(ccs) > 1:
        add(res, "weak", "Location", "Geolocation sources disagree about sender IP %s (%s)" % (ip, listing),
            "Disagreement is common for VPN and mobile addresses.")
        au(res, "neutral", "Sources disagree about sender IP %s: %s" % (ip, listing))
    elif anon:
        au(res, "neutral", "Sender IP %s is a VPN/proxy exit in %s (%s); this hides the person's "
                           "location" % (ip, where, listing))
    else:
        au(res, "for", "Sender IP %s geolocates to %s (%s). A VPN exit in %s or a "
                       "'residential proxy' would also look like this." % (ip, where, listing, TARGET.name))
    if rd and rd.upper() != top:
        res["notes"].append("Sender IP %s is registered to an organisation in %s but is used in %s. "
                            "Registration country is the owner's address, not the user's." % (ip, rd, top))
    # Timezone cross-check: the IP's current UTC offset against the Date line offset
    off = tz_minutes(res.get("date"))
    if geo.get("offset") is not None and off is not None and off != 0 and not anon:
        ip_off = int(geo["offset"]) // 60
        if abs(ip_off - off) > 60:
            add(res, "moderate", "Location",
                "Date timezone %s does not match the sender IP's timezone (%s, %s)" %
                (fmt_offset(off), geo.get("timezone", "?"), fmt_offset(ip_off)),
                "The device's clock setting and its internet connection point to different places. "
                "Tolerance of 1 h allows for daylight-saving differences between the email date and today.")


def domain_checks(res, net, addr, role):
    dom = addr_domain(addr)
    if not dom or is_freemail(dom) or domain_match(dom, ALIAS_FORWARDERS) or domain_match(dom, PRIVACY_MAIL):
        return
    rec = {"domain": dom}
    res.setdefault("domains", {})[dom] = rec
    mx = net.records(dom, "MX")
    rec["mx"] = mx
    if mx == []:
        a = net.records(dom, "A")
        if not a:
            add(res, "moderate", "Sender address", "%s domain %s cannot receive email (no mail server)" % (role, dom),
                "A real person's address can receive replies. A domain with no mail server is "
                "made up or used only to send.")
    txt = net.records(dom, "TXT") or []
    rec["spf"] = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc = net.records("_dmarc." + dom, "TXT") or []
    rec["dmarc"] = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    if mx and not rec["spf"]:
        add(res, "weak", "Sender address", "%s domain %s publishes no SPF record" % (role, dom),
            "Without SPF anyone can send mail in this domain's name; most maintained domains publish one.")
    rd = rdap_domain(net, reg_domain(dom))
    if rd and rd.get("registered"):
        age = (dt.datetime.now(dt.timezone.utc) - rd["registered"]).days
        rec["age_days"] = age
        rec["registrar"] = rd.get("registrar", "")
        if age < 30:
            add(res, "strong", "Sender address", "%s domain %s was registered %d days ago" % (role, dom, age),
                "Scammers register fresh domains because they are not yet on blocklists.")
        elif age < 180:
            add(res, "moderate", "Sender address", "%s domain %s is under 6 months old (%d days)" % (role, dom, age))
        elif age < 365:
            add(res, "weak", "Sender address", "%s domain %s is under a year old (%d days)" % (role, dom, age))
    for r in net.dbl_domain(reg_domain(dom)):
        rec.setdefault("dbl", []).append(r)
        if r["listed"]:
            add(res, "strong", "Reputation", "%s domain %s is on the %s domain blocklist (%s)" % (role, dom, r["list"], ",".join(r["codes"])))


def address_reputation(res, net, addr, role):
    rec = res.setdefault("address_checks", {}).setdefault(addr, {})
    sfs = stopforumspam(net, email_addr=addr)
    rec["sfs"] = sfs
    if sfs and sfs.get("appears"):
        conf = float(sfs.get("confidence") or 0)
        add(res, "strong" if conf >= 50 else "moderate", "Reputation",
            "%s address %s is in the StopForumSpam database (%s reports, last %s)" %
            (role, addr, sfs.get("frequency"), sfs.get("lastseen", "?")),
            "This address has been used for fake or spam sign-ups elsewhere. Only an MD5 hash of the "
            "address was sent to StopForumSpam.")
    q = ipqs_email(net, addr)
    rec["ipqs"] = q
    if q:
        if q.get("disposable"):
            add(res, "strong", "Anonymisation", "IPQualityScore: %s is a disposable address" % addr)
        if q.get("recent_abuse"):
            add(res, "strong", "Reputation", "IPQualityScore: %s has recent abuse reports" % addr)
        fs = q.get("fraud_score") or 0
        if fs >= 85:
            add(res, "strong", "Reputation", "IPQualityScore email fraud score %d for %s (0-100, higher is worse)" % (fs, addr))
        elif fs >= 75:
            add(res, "moderate", "Reputation", "IPQualityScore email fraud score %d for %s" % (fs, addr))
        if q.get("valid") is False:
            add(res, "moderate", "Sender address", "IPQualityScore: %s does not appear to be a working mailbox" % addr)
        fsn = (q.get("first_seen") or {}).get("human")
        if fsn:
            rec["first_seen"] = fsn


def analyse_online(res, net, geo_map):
    if res["not_header"]:
        return
    sender = res.get("sender_ip")
    # Is the sender IP the sender's own mail server (business domain) rather than their device?
    if sender:
        info = res["ips"][sender]
        fdom = addr_domain(res.get("from_addr", ""))
        res["own_server"] = not info.get("client") and not is_freemail(fdom)
    for ip, info in res["ips"].items():
        analyse_ip_online(net, info, geo_map.get(ip))
    # A provider claim that reverse DNS disproved may have changed the sender choice
    if not sender:
        for idx, h in enumerate(res["hops"] if res["boundary"] is None else res["hops"][:res["boundary"] + 1]):
            for ip in h["from_ips"]:
                if ip in res["ips"] and not res["ips"][ip].get("provider"):
                    sender = ip
                    break
            if sender:
                break
        if sender:
            res["sender_ip"] = sender
            res["sender_ip_how"] = "first hop not confirmed to belong to a large provider"
            res["ips"][sender]["is_sender"] = True
            analyse_ip_online(net, res["ips"][sender], geo_map.get(sender))
            res["notes"] = [n for n in res["notes"] if not n.startswith("The sender's own IP")]
    for ip, info in res["ips"].items():
        if info.get("provider") and not info.get("is_sender"):
            continue
        ip_findings(res, info, relay=not info.get("is_sender"))
    if sender:
        location_assessment(res, res["ips"][sender])
    for role, addr in res.get("sender_addresses", []):
        domain_checks(res, net, addr, role)
        address_reputation(res, net, addr, role)
    for host in res.get("link_domains", []):
        for b in net.dbl_domain(reg_domain(host)):
            res.setdefault("link_dbl", []).append((host, b))
            if b["listed"]:
                add(res, "strong", "Reputation", "Link in the message points to %s, which is on the %s domain blocklist" % (host, b["list"]))


# ----------------------------------------------------------------------------------------------
# Reply-line timezone inference (needs the original email the sender replied to)
# ----------------------------------------------------------------------------------------------
def load_originals(path):
    """Message-ID -> UTC send time for your own sent emails (file or folder)."""
    out = {}
    if not path:
        return out
    for p in find_inputs(os.path.abspath(os.path.expanduser(path))):
        try:
            msg = HeaderParser(policy=email.policy.compat32).parsestr(extract_header_block(read_text(p)), headersonly=True)
        except Exception:
            continue
        mid, d = unfold(msg.get("Message-ID") or "").strip(), parse_date(unfold(msg.get("Date") or ""))
        if mid and d is not None and d.tzinfo is not None:
            out[norm_msgid(mid)] = d
    return out


def infer_quote_offsets(results, originals):
    known = dict(originals)
    for r in results:
        if not r["not_header"] and r.get("message_id") and r.get("date") is not None and r["date"].tzinfo:
            known.setdefault(norm_msgid(r["message_id"]), r["date"])
    for r in results:
        if r["not_header"] or not r.get("attribution"):
            continue
        ref = next((known[m] for m in r.get("reply_ids", []) if m in known), None)
        if ref is None:
            r["notes"].append(
                "The message quotes an earlier email ('%s...'). Supplying that earlier email with "
                "--originals would reveal the sender's display timezone (see README)." % r["attribution"][:70])
            continue
        off = infer_offset(r.get("attribution_times", []), ref)
        if off is None:
            r["notes"].append("The quoted reply line could not be matched to the original email's "
                              "send time, so no timezone was inferred from it.")
            continue
        r["quote_offset"] = off
        r["quote_ref"] = ref
        assess_offset(r, off, (ref.astimezone(dt.timezone.utc) + dt.timedelta(minutes=off)).date(),
                      "Sender's display clock (from the quoted reply line)")
        doff = tz_minutes(r.get("date"))
        if doff not in (None, 0) and off != 0 and doff != off:
            add(r, "weak", "Header integrity",
                "Date line timezone %s disagrees with the reply-line timezone %s" % (fmt_offset(doff), fmt_offset(off)),
                "One device or account shows two timezones. The Date line can be set by the "
                "sending program; the reply line follows the account's display setting.")


# ----------------------------------------------------------------------------------------------
# Web form export (CSV), such as a Qualtrics, Google Forms or sign-up page export. The form
# records each submitter's IP even when the email header does not.
# ----------------------------------------------------------------------------------------------
FORM_COLS = {
    "ip": ["ipaddress", "ip", "ipaddr", "respondentip", "remoteip", "clientip"],
    "email": ["recipientemail", "email", "emailaddress", "contactemail", "youremail", "emailaddr"],
    "id": ["responseid", "recordid", "respondentid", "id", "responseno"],
    "start": ["startdate", "starttime", "recordeddate", "timestamp", "submitdate", "datestamp"],
    "duration": ["durationinseconds", "duration", "durationseconds", "timetaken"],
    "lat": ["locationlatitude", "latitude"],
    "lon": ["locationlongitude", "longitude"],
    "lang": ["userlanguage"],
    "recaptcha": ["qrecaptchascore", "recaptchascore"],
    "dup": ["qrelevantidduplicate"],
    "dupscore": ["qrelevantidduplicatescore"],
    "fraud": ["qrelevantidfraudscore"],
    "ballot": ["qballotboxstuffing"],
}


def _to_float(s):
    try:
        return float(str(s).strip())
    except (TypeError, ValueError):
        return None


def load_form(path):
    """Read a web form export. Returns (records, column map, number of rows skipped)."""
    text = read_text(path)
    try:
        dialect = csv.Sniffer().sniff(text[:5000], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows:
        return [], {}, 0
    header, data = rows[0], rows[1:]
    norm = [re.sub(r"[^a-z0-9]", "", h.lower()) for h in header]
    cols = {}
    for key, names in FORM_COLS.items():
        for n in names:
            if n in norm:
                cols[key] = norm.index(n)
                break

    def content_col(test):
        best, frac = None, 0.0
        for j in range(len(header)):
            vals = [r[j].strip() for r in data if j < len(r) and r[j].strip()]
            if vals:
                f = sum(1 for v in vals if test(v)) / float(len(vals))
                if f > frac:
                    best, frac = j, f
        return best if frac >= 0.5 else None

    if "ip" not in cols:
        cols["ip"] = content_col(lambda v: norm_ip(v) is not None)
    j = cols.get("email")
    if j is not None and not any(j < len(r) and EMAIL_RE.fullmatch(r[j].strip()) for r in data):
        # A named column that holds no address at all, such as Qualtrics RecipientEmail in an
        # anonymous-link survey: the respondent typed their address into a question instead.
        del cols["email"]
    if "email" not in cols:
        cols["email"] = content_col(lambda v: bool(EMAIL_RE.fullmatch(v)))
    records, skipped = [], 0
    for i, r in enumerate(data, start=2):
        def cell(k):
            j = cols.get(k)
            return r[j].strip() if j is not None and j < len(r) else ""
        if any(c.strip().startswith('{"ImportId"') for c in r):
            continue  # Qualtrics third header row
        if not any(c.strip() for c in r) or any(
                re.sub(r"[^a-z0-9]", "", cell(k).lower()) in FORM_COLS[k] for k in ("ip", "email", "id") if cell(k)):
            skipped += 1  # blank row, or Qualtrics second header row ("IP Address", "Response ID")
            continue
        ip = norm_ip(cell("ip")) if cell("ip") else None
        em = cell("email").lower()
        em = em if EMAIL_RE.fullmatch(em) else ""
        # Every other row is a submission and is kept, even with neither IP nor email: the export
        # is the master list of people to check.
        rec = {k: cell(k) for k in FORM_COLS}
        rec.update({"line": i, "ip": ip, "email": em, "id": cell("id") or "line %d" % i})
        records.append(rec)
    return records, {k: header[v] for k, v in cols.items() if v is not None}, skipped


def form_row_result(rec, csv_path, net, median_duration):
    res = {"file": csv_path, "file_name": "form %s" % rec["id"], "is_form": True, "row": rec,
           "findings": [], "au": [], "notes": [], "ips": {}, "not_header": False,
           "from_addr": rec["email"], "reply_to": [], "mailer": "", "mid_host": "",
           "sender_addresses": [("Form email", rec["email"])] if rec["email"] else [],
           "sender_ip": None}
    ip = rec["ip"]
    if ip and is_public(ip):
        res["sender_ip"] = ip
        res["ips"][ip] = {"ip": ip, "roles": ["recorded by the web form"], "provider": None,
                          "client": True, "is_sender": True}
    elif ip:
        res["notes"].append("The recorded IP %s is private or reserved, so it cannot be located." % ip)
    else:
        res["notes"].append("The web form recorded no IP address for this submission.")
    for role, addr in res["sender_addresses"]:
        address_checks_offline(res, net.disposable(), role, addr)
    # Thresholds below are those documented by Qualtrics (support page "Fraud Detection");
    # check that page if Qualtrics changes them.
    rc = _to_float(rec.get("recaptcha"))
    if rc is not None and rc < 0.5:
        add(res, "moderate", "Form", "reCAPTCHA score %.2f (below 0.5 suggests a bot)" % rc,
            "Google reCAPTCHA scores run from 0 to 1; higher means more likely a human.")
    if str(rec.get("dup", "")).strip().lower() in ("true", "1", "yes"):
        add(res, "strong", "Form", "The form platform flagged this submission as a likely duplicate (Q_RelevantIDDuplicate)",
            "The same device or browser has already submitted this form.")
    ds = _to_float(rec.get("dupscore"))
    if ds is not None and ds >= 75:
        add(res, "strong", "Form", "Duplicate score %.0f (75 or more means likely duplicate; 0-100, higher is worse)" % ds)
    fs = _to_float(rec.get("fraud"))
    if fs is not None and fs >= 30:
        add(res, "moderate", "Form", "Fraud score %.0f (30 or more means likely fraudulent; 0-100, higher is worse)" % fs)
    if str(rec.get("ballot", "")).strip().lower() in ("true", "1", "yes"):
        add(res, "moderate", "Form", "The form platform flagged ballot-box stuffing (repeat submission from one browser)")
    dur = _to_float(rec.get("duration"))
    if dur is not None and median_duration and dur < median_duration / 3.0:
        add(res, "weak", "Form", "Finished in %.0f s, under a third of the median %.0f s" % (dur, median_duration),
            "Very fast completion suggests answers were not read. The one-third cut-off is a common "
            "rule of thumb, chosen here without calibration.")
    lat, lon = _to_float(rec.get("lat")), _to_float(rec.get("lon"))
    if lat is not None and lon is not None and res["sender_ip"] and TARGET.code == "AU":
        # Rough box around mainland Australia, Tasmania and Lord Howe Island (degrees)
        inside = -44.0 <= lat <= -10.0 and 112.0 <= lon <= 159.5
        res["ips"][res["sender_ip"]]["form_geo"] = "AU" if inside else "non-AU"
    return res


def analyse_form_online(rows, net, geo_map, workers=6):
    """IP lookups once per unique IP (in parallel), then per-submission findings."""
    uniq = {}
    for r in rows:
        ip = r["sender_ip"]
        if ip and ip not in uniq:
            uniq[ip] = {"ip": ip, "roles": ["recorded by the web form"], "provider": None,
                        "client": True, "is_sender": True}
    done = [0]

    def work_ip(ip):
        analyse_ip_online(net, uniq[ip], geo_map.get(ip))
        done[0] += 1
        if done[0] % 10 == 0 or done[0] == len(uniq):
            print("      form IPs checked: %d/%d" % (done[0], len(uniq)))

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(work_ip, list(uniq)))
    for r in rows:
        ip = r["sender_ip"]
        if ip:
            info = dict(uniq[ip])
            if "form_geo" in r["ips"][ip]:
                info["form_geo"] = r["ips"][ip]["form_geo"]
            r["ips"][ip] = info
            ip_findings(r, info)
            location_assessment(r, info)

    def work_addr(r):
        for role, addr in r["sender_addresses"]:
            domain_checks(r, net, addr, role)
            address_reputation(r, net, addr, role)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(work_addr, rows))


def link_form(results, rows):
    """Attach web form evidence to emails sent from the same inbox."""
    by_box = defaultdict(list)
    for row in rows:
        if row["from_addr"]:
            by_box[canonical_mailbox(row["from_addr"])].append(row)
    for r in results:
        if r["not_header"]:
            continue
        linked = []
        for _, a in r.get("sender_addresses", []):
            for row in by_box.get(canonical_mailbox(a), []):
                if row not in linked:
                    linked.append(row)
        r["form_links"] = [row["row"]["id"] for row in linked]
        titles = {f["title"] for f in r["findings"]}
        for row in linked:
            row.setdefault("email_links", []).append(r["file_name"])
            rid = row["row"]["id"]
            for f in row["findings"]:
                if f["severity"] in ("strong", "moderate") and f["category"] != "Sender address":
                    t = "Form submission %s from this sender: %s" % (rid, f["title"])
                    if t not in titles:
                        add(r, f["severity"], "Form", t, f["detail"])
                        titles.add(t)
            for d, t in row["au"]:
                au(r, d, "Form submission %s: %s" % (rid, t))
            mismatch = email_tz_vs_form_ip(r, row)
            if mismatch:
                add(r, "moderate", "Location",
                    "Email Date timezone %s does not match the timezone of form submission %s's IP (%s)" %
                    (fmt_offset(mismatch[0]), rid, mismatch[1]),
                    "The email and the form submission point to different places. Tolerance 1 h.")
        if linked and not r.get("sender_ip"):
            r["notes"] = [n for n in r["notes"] if not n.startswith("The sender's own IP")]
            r["notes"].append("This header hides the sender's IP, but form submission(s) %s came from "
                              "the same inbox; their IP evidence is included above under 'Form'."
                              % ", ".join(r["form_links"]))
        if rows and not linked:
            r["notes"].append("No form submission gave this sender's address (%s), so this email is "
                              "not part of any submission's report. The person may have used another "
                              "address on the form; check the links in summary.txt."
                              % ", ".join(a for _, a in r.get("sender_addresses", [])))


def email_tz_vs_form_ip(email_res, row):
    """(Date-line offset in min, IP timezone name) when an email's Date offset and the timezone of
    a form submission's IP differ by more than 1 h; None otherwise or when either is unusable."""
    info = row["ips"].get(row["sender_ip"] or "", {})
    geo = info.get("geo") or {}
    off = tz_minutes(email_res.get("date"))
    if geo.get("offset") is None or off in (None, 0) or info.get("anonymised"):
        return None
    if abs(int(geo["offset"]) // 60 - off) > 60:
        return off, geo.get("timezone", "?")
    return None


def _as_form_role(text, roles):
    """Rewrite 'From address ...' as 'Form email address ...' when the From address is the same
    inbox as the form's, so one address's checks are not counted twice."""
    for role in roles:
        if text.startswith(role + " "):
            return "Form email" + text[len(role):]
    return text


def fold_emails_into_submissions(results, rows, native, emails_supplied):
    """Add each submitter's emails to their form submission as supporting evidence.

    The form export is the master list: one submission is one person to assess, and its score
    and verdict cover the form and every email from the same inbox. `native` maps id(email) to
    that email's (findings, location clues) from before link_form copied form evidence into it,
    so no form evidence returns to the submission a second time. A finding seen in several of the
    person's emails is counted once, so repeated mail does not inflate the score. Copied findings
    carry via='email', which lets the reports show how much of the score the emails supplied."""
    by_name = {r["file_name"]: r for r in results}
    for row in rows:
        names = row.get("email_links", [])
        if not names:
            if emails_supplied and row["from_addr"]:
                row["notes"].append("No email in the supplied folder came from this submission's "
                                    "address, so only the form evidence is assessed.")
            elif emails_supplied:
                row["notes"].append("The submission gave no email address, so no email could be "
                                    "matched to it.")
            continue
        own = {f["title"] for f in row["findings"]}
        own_clues = set(row["au"])
        box = canonical_mailbox(row["from_addr"])
        merged, clues = {}, {}
        for name in names:
            e = by_name[name]
            findings, clue_list = native[id(e)]
            roles = [role for role, a in e.get("sender_addresses", []) if canonical_mailbox(a) == box]
            for f in findings:
                key = _as_form_role(f["title"], roles)
                if key not in own:
                    merged.setdefault(key, (f, []))[1].append(name)
            for d, t in clue_list:
                if (d, _as_form_role(t, roles)) not in own_clues:
                    clues.setdefault((d, t), []).append(name)
            mismatch = email_tz_vs_form_ip(e, row)
            if mismatch:
                f = {"severity": "moderate", "category": "Location",
                     "title": "Email Date timezone %s does not match the timezone of this submission's IP (%s)"
                              % (fmt_offset(mismatch[0]), mismatch[1]),
                     "detail": "The email and the form submission point to different places. Tolerance 1 h."}
                merged.setdefault(f["title"], (f, []))[1].append(name)
        for f, seen in merged.values():
            detail = (f["detail"] + " " if f["detail"] else "") + "Seen in: %s." % ", ".join(seen)
            add(row, f["severity"], f["category"], "Email evidence: " + f["title"], detail)
            row["findings"][-1]["via"] = "email"
        for (d, t), seen in clues.items():
            au(row, d, "Email %s: %s" % (", ".join(seen), t))


# ----------------------------------------------------------------------------------------------
# Cross-email correlation (folder mode)
# ----------------------------------------------------------------------------------------------
def correlate(results):
    groups = defaultdict(list)
    for r in results:
        if r["not_header"]:
            continue
        ip = r.get("sender_ip")
        info = r["ips"].get(ip, {}) if ip else {}
        geo = info.get("geo") or {}
        if ip:
            groups[("ip", ip)].append(r)
            a = ipaddress.ip_address(ip)
            pref = ipaddress.ip_network("%s/%d" % (ip, 24 if a.version == 4 else 48), strict=False)
            groups[("net", str(pref))].append(r)
            if geo.get("as") and (geo.get("hosting") or geo.get("proxy")):
                groups[("asn", geo["as"])].append(r)
        for role, addr in r.get("sender_addresses", []):
            groups[("mailbox", canonical_mailbox(addr))].append(r)
        for rt in r.get("reply_to", []):
            groups[("replyto", rt)].append(r)
        mh = r.get("mid_host", "")
        if mh and not domain_match(mh, PROVIDER_SUFFIXES) and not mh.startswith("localhost"):
            groups[("midhost", mh)].append(r)
        if r.get("mailer"):
            groups[("mailer", r["mailer"])].append(r)
        for p in r.get("phones", []):
            groups[("phone", p)].append(r)
        for a in r.get("body_emails", []):
            groups[("contact", canonical_mailbox(a))].append(r)
        if r.get("is_form") and r.get("from_addr"):
            groups[("formemail", r["from_addr"])].append(r)

    clusters = []
    for (kind, key), members in groups.items():
        uniq = list({id(m): m for m in members}.values())
        # Identity = the inbox an address delivers to; a form submission with no email is its own
        froms = sorted({canonical_mailbox(m["from_addr"]) if m.get("from_addr") else m["file_name"]
                        for m in uniq})
        if len(uniq) < 2:
            continue
        if kind == "formemail":
            sev, title = "moderate", "The same email address %s submitted the form %d times" % (key, len(uniq))
            detail = "Repeat submissions from one person; check whether each one was accepted."
        elif kind == "mailbox":
            # One person may email as j.ohn.smith@ and submit the form as johnsmith@; only
            # several spellings among emails, or among form submissions, are suspicious.
            spell_e = {a for m in uniq if not m.get("is_form")
                       for _, a in m.get("sender_addresses", []) if canonical_mailbox(a) == key}
            spell_s = {a for m in uniq if m.get("is_form")
                       for _, a in m.get("sender_addresses", []) if canonical_mailbox(a) == key}
            if len(spell_e) < 2 and len(spell_s) < 2:
                continue
            spellings = sorted(spell_e | spell_s)
            sev, title = "strong", "Different-looking addresses that deliver to one inbox: %s" % ", ".join(spellings)
            detail = ("Gmail ignores dots and anything after '+', and most providers ignore '+tags'. "
                      "These addresses all reach %s, so one person sent all of them." % key)
        else:
            if len(froms) < 2:
                continue
            mobile = any((m["ips"].get(m.get("sender_ip") or "", {}).get("geo") or {}).get("mobile") for m in uniq)
            if kind == "ip":
                sev = "moderate" if mobile else "strong"
                title = "Same sender IP %s used by %d different senders or form submissions" % (key, len(froms))
                detail = ("One connection sent mail as several people. Households, offices and "
                          "workplace networks share IPs, and mobile carriers share them widely, "
                          "so check whether these people could plausibly share a connection.")
            elif kind == "net":
                if len({m.get("sender_ip") for m in uniq}) < 2:
                    continue  # one shared IP is already reported as an exact match
                sev = "weak" if mobile else "moderate"
                title = "Sender IPs in the same block %s across %d addresses" % (key, len(froms))
                detail = "Neighbouring addresses from one provider block; weaker than an exact match."
            elif kind == "asn":
                sev, title = "moderate", "Same VPN/hosting network (%s) across %d addresses" % (key, len(froms))
                detail = "Several 'different' people all chose the same data-centre or VPN network."
            elif kind == "replyto":
                sev, title = "strong", "Same Reply-To %s on mail from %d different addresses" % (key, len(froms))
                detail = "Replies to all these 'people' go to one mailbox."
            elif kind == "midhost":
                sev, title = "moderate", "Same composing machine (%s) for %d different addresses" % (key, len(froms))
                detail = "The Message-ID names the machine that composed the message; one machine wrote all of these."
            elif kind == "phone":
                sev, title = "strong", "Same phone number +%s given by %d different senders" % (key, len(froms))
                detail = "Several 'different' people gave one phone number."
            elif kind == "contact":
                sev, title = "strong", "Same contact address %s given by %d different senders" % (key, len(froms))
                detail = "Several 'different' people asked to be contacted at one address."
            else:
                sev, title = "weak", "Same mail program '%s' across %d addresses" % (key, len(froms))
                detail = "Popular programs (Outlook, iPhone Mail) are shared by many; unusual ones are more telling."
                if re.search(r"iphone|ipad|android|outlook|apple mail|thunderbird|gmail|mac os", key, re.I):
                    continue
        files = [m["file_name"] for m in uniq]
        clusters.append({"kind": kind, "key": key, "severity": sev, "title": title,
                         "detail": detail, "files": files, "addresses": froms})
        for m in uniq:
            others = [f for f in files if f != m["file_name"]]
            add(m, sev, "Correlation", title, detail + " Others: " + ", ".join(others))
    return clusters


# ----------------------------------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------------------------------
def score(res):
    pts = sum(SEVERITY_POINTS[f["severity"]] for f in res["findings"])
    res["score"] = pts
    res["score_emails"] = sum(SEVERITY_POINTS[f["severity"]] for f in res["findings"] if f.get("via") == "email")
    res["level"] = level_for(pts)
    fors = sum(1 for d, _ in res["au"] if d == "for")
    against = sum(1 for d, _ in res["au"] if d == "against")
    if against and not fors:
        res["au_verdict"] = "INCONSISTENT with a sender in %s" % TARGET.name
    elif against and fors:
        res["au_verdict"] = "MIXED: some clues point to %s, some away" % TARGET.name
    elif fors:
        res["au_verdict"] = "CONSISTENT with %s (this cannot prove it)" % TARGET.name
    else:
        res["au_verdict"] = "UNDETERMINED (no location clues)"


def sorted_findings(res):
    return sorted(res["findings"], key=lambda f: (SEVERITY_RANK[f["severity"]], f["category"]))


def report_text(res, net, trace=None):
    L = []
    L.append("=" * 100)
    L.append("EMAIL HEADER CHECK: %s" % res["file_name"])
    L.append("=" * 100)
    if res["not_header"]:
        L += res["notes"]
        return "\n".join(L)
    L.append("From       : %s <%s>" % (res.get("from_name", ""), res.get("from_addr", "")))
    if res.get("reply_to"):
        L.append("Reply-To   : %s" % ", ".join(res["reply_to"]))
    if res.get("return_path"):
        L.append("Return-Path: %s" % res["return_path"])
    L.append("Subject    : %s" % res.get("subject", ""))
    L.append("Date       : %s" % res.get("date_raw", ""))
    L.append("Message-ID : %s" % res.get("message_id", ""))
    if res.get("mailer"):
        L.append("Mailer     : %s" % res["mailer"])
    L.append("")
    L.append("VERDICT: %s   (score %d; strong = 6, moderate = 3, weak = 1 point; thresholds 3/6/12 are arbitrary)"
             % (res["level"], res["score"]))
    L.append("%s: %s" % (TARGET.name.upper(), res["au_verdict"]))
    for t in TARGET.limits():
        L.append(wrap("Not checked: " + t, "  "))
    L.append("")
    h = "--- Evidence about a location in %s " % TARGET.name
    L.append(h + "-" * max(3, 100 - len(h)))
    if not res["au"]:
        L.append("    (no location clues in this header)")
    for d, t in res["au"]:
        L.append(wrap("[%s] %s" % (d.upper(), t), "    ").replace("    ", "  - ", 1))
    L.append("")
    L.append("--- Findings, most serious first " + "-" * 66)
    fs = sorted_findings(res)
    if not fs:
        L.append("    (none)")
    for f in fs:
        L.append("  [%-8s] %s: %s" % (f["severity"].upper(), f["category"], f["title"]))
        if f["detail"]:
            L.append(wrap(f["detail"], "               "))
    if res["notes"]:
        L.append("")
        L.append("--- Notes " + "-" * 89)
        for n in res["notes"]:
            L.append(wrap(n, "    ").replace("    ", "  - ", 1))
    L.append("")
    L.append("--- Route the email took (oldest hop first) " + "-" * 55)
    sip = res.get("sender_ip")
    if sip:
        L.append("  Sender IP: %s  (%s)" % (sip, res.get("sender_ip_how", "")))
    for idx, h in enumerate(res.get("hops", [])):
        mark = "  <== entered your mail system" if idx == res.get("boundary") else ""
        ips = []
        for ip in h["from_ips"]:
            info = res["ips"].get(ip, {})
            g = info.get("geo") or {}
            tag = ip
            if g:
                tag += " [%s, %s]" % (g.get("countryCode", "?"), (g.get("org") or g.get("isp") or "")[:40])
            if info.get("provider"):
                tag += " {provider}"
            ips.append(tag)
        delay = h.get("delay_s")
        L.append("  %2d. from %s%s -> by %s%s%s" % (
            idx + 1, h["from_names"][0] if h["from_names"] else (h["helo"] or "?"),
            (" (" + "; ".join(ips) + ")") if ips else "", h["by_host"] or "?",
            (" with " + h["with"]) if h["with"] else "", mark))
        if h["date"] is not None:
            L.append("      at %s%s" % (h["date"].isoformat(), (" (+%.0f s)" % delay) if isinstance(delay, (int, float)) and delay >= 0 else ""))
    L.append("")
    L.append("--- IP address details " + "-" * 77)
    for ip, info in res["ips"].items():
        L.append("  %s%s" % (ip, "   <== SENDER IP" if info.get("is_sender") else ""))
        L.append("      role      : %s" % "; ".join(info["roles"]))
        if info.get("provider"):
            L.append("      provider  : %s (location of this hop says nothing about the sender)" % info["provider"])
        if info.get("ptr") is not None and net.enabled:
            L.append("      reverse DNS: %s%s" % (", ".join(info["ptr"]) or "(none)",
                                                   {True: " (forward-confirmed)", False: " (NOT forward-confirmed)", None: ""}[info.get("fcrdns")]))
        rd = info.get("rdap")
        if rd:
            L.append("      owner     : %s %s%s" % (rd.get("name", ""), ("/ " + "; ".join(rd["orgs"][:2])) if rd.get("orgs") else "",
                                                     (" [" + rd["country"] + "]") if rd.get("country") else ""))
            L.append("      registry  : %s; range %s%s" % (rd.get("rir", ""), rd.get("range", ""),
                                                         ("; abuse contact " + ", ".join(rd["abuse"][:2])) if rd.get("abuse") else ""))
        g = info.get("geo")
        if g:
            L.append("      ip-api.com: %s, %s, %s | ISP %s | %s | proxy=%s hosting=%s mobile=%s | tz %s" % (
                g.get("city", ""), g.get("regionName", ""), g.get("country", ""), g.get("isp", ""), g.get("as", ""),
                g.get("proxy"), g.get("hosting"), g.get("mobile"), g.get("timezone", "")))
        w = info.get("ipwho")
        if w:
            c = w.get("connection") or {}
            L.append("      ipwho.is  : %s, %s | %s" % (w.get("city", ""), w.get("country", ""), c.get("isp", "") or c.get("org", "")))
        pc = info.get("proxycheck")
        if pc:
            L.append("      proxycheck: proxy=%s type=%s risk=%s provider=%s country=%s" % (
                pc.get("proxy"), pc.get("type"), pc.get("risk"), pc.get("provider"), pc.get("isocode")))
        if "tor_list" in info:
            L.append("      Tor list  : %s" % ("EXIT NODE" if info["tor_list"] else "not a current exit node"))
        sfs = info.get("sfs")
        if sfs is not None:
            L.append("      StopForumSpam: %s" % (("listed %s times, confidence %s%%, last %s" % (sfs.get("frequency"), sfs.get("confidence"), sfs.get("lastseen"))) if sfs.get("appears") else "not listed"))
        ab = info.get("abuseipdb")
        if ab:
            L.append("      AbuseIPDB : confidence %s%%, %s reports, usage '%s', ISP %s" % (
                ab.get("abuseConfidenceScore"), ab.get("totalReports"), ab.get("usageType"), ab.get("isp")))
        iq = info.get("ipqs")
        if iq:
            L.append("      IPQS      : fraud score %s, vpn=%s proxy=%s tor=%s recent_abuse=%s" % (
                iq.get("fraud_score"), iq.get("vpn"), iq.get("proxy"), iq.get("tor"), iq.get("recent_abuse")))
        if info.get("dnsbl"):
            listed = [d for d in info["dnsbl"] if d["listed"]]
            other = [d for d in info["dnsbl"] if not d["listed"] and d["status"] != "not listed"]
            L.append("      blocklists: %d checked, %d listed" % (len(info["dnsbl"]), len(listed)))
            for d in listed:
                L.append("         LISTED on %s: %s %s" % (d["list"], d["meaning"], d["status"]))
            for d in other:
                L.append("         %s: %s" % (d["list"], d["status"]))
    if res.get("sender_addresses"):
        L.append("")
        L.append("--- Sender address checks " + "-" * 73)
        for role, addr in res["sender_addresses"]:
            ac = (res.get("address_checks") or {}).get(addr, {})
            dom = addr_domain(addr)
            kind = "free web-mail" if is_freemail(dom) else (
                "Australian ISP" if TARGET.code == "AU" and dom in AU_ISP_MAIL_DOMAINS else "own/other domain")
            L.append("  %-8s %s  (%s; same inbox as %s)" % (role, addr, kind, canonical_mailbox(addr)))
            if ac.get("sfs") is not None:
                L.append("      StopForumSpam (hashed): %s" % ("LISTED" if ac["sfs"].get("appears") else "not listed"))
            if ac.get("ipqs"):
                q = ac["ipqs"]
                L.append("      IPQS: valid=%s disposable=%s fraud=%s leaked=%s first seen %s" % (
                    q.get("valid"), q.get("disposable"), q.get("fraud_score"), q.get("leaked"), ac.get("first_seen", "?")))
            drec = (res.get("domains") or {}).get(dom)
            if drec:
                L.append("      domain %s: MX %s | SPF %s | DMARC %s | age %s days %s" % (
                    dom, "yes" if drec.get("mx") else "NO", "yes" if drec.get("spf") else "no",
                    "yes" if drec.get("dmarc") else "no", drec.get("age_days", "?"),
                    ("| registrar " + drec["registrar"]) if drec.get("registrar") else ""))
                for b in drec.get("dbl", []):
                    if b["status"] != "not listed":
                        L.append("         %s: %s" % (b["list"], b["status"]))
    L.append("")
    L.append("--- Clues in the message text " + "-" * 69)
    if not res.get("has_body"):
        L.append(wrap("This file holds only the header. Saving the whole email (.eml, or 'Download "
                      "original' in Gmail) adds clues from the text: phone numbers, the timezone "
                      "and language of the reply line, links and other addresses given.", "    "))
    else:
        L.append("  phone numbers given : %s" % (", ".join("+" + p for p in res.get("phones", [])) or "none"))
        if res.get("attribution"):
            L.append("  reply line          : \"%s\" (%s)" % (res["attribution"][:80], res.get("attribution_lang") or "language unknown"))
        if res.get("quote_offset") is not None:
            L.append("  sender's display tz : %s (reply-line time compared with the original sent %s UTC)" % (
                fmt_offset(res["quote_offset"]), res["quote_ref"].astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")))
        if res.get("html_langs"):
            L.append("  HTML language tags  : %s" % ", ".join(res["html_langs"]))
        if res.get("link_domains"):
            L.append("  linked domains      : %s" % ", ".join(res["link_domains"]))
            for host, b in res.get("link_dbl", []):
                if b["status"] != "not listed":
                    L.append("      %s on %s: %s" % (host, b["list"], b["status"]))
        if res.get("body_emails"):
            L.append("  other addresses     : %s" % ", ".join(res["body_emails"]))
        if res.get("device"):
            L.append("  device signature    : %s" % res["device"])
    if res.get("form_links"):
        L.append("")
        L.append("--- Form submissions from this sender's inbox " + "-" * 52)
        for rid in res["form_links"]:
            L.append("  submission %s (details in form_reports.txt)" % rid)
    a = res.get("auth") or {}
    L.append("")
    L.append("--- Authentication (as judged by your mail system) " + "-" * 48)
    L.append("  SPF=%s  DKIM=%s  DMARC=%s  compauth=%s  signing domains: %s" % (
        a.get("spf", "-"), a.get("dkim", "-"), a.get("dmarc", "-"), a.get("compauth", "-"),
        ", ".join(res.get("dkim_domains", [])) or "-"))
    if res.get("languages") or res.get("charsets"):
        L.append("  languages: %s   character sets: %s" % (", ".join(res.get("languages", [])) or "-",
                                                         ", ".join(res.get("charsets", [])) or "-"))
    if trace:
        L.append("")
        L.append("--- Traceroute from THIS computer to the sender IP " + "-" * 48)
        L.append(wrap("This shows the network path from you to that address today, not the path the "
                      "email took. Its value is in confirming which network and country the address "
                      "sits in.", "    "))
        L.append("    Country path: %s" % trace.get("country_path", "?"))
        for line in trace.get("raw", "").splitlines():
            L.append("    | " + line)
    return "\n".join(L)


LIMITATIONS = """\
HOW TO READ THESE RESULTS
- Lines in a header below the point where it entered your mail system were written by servers you
  do not control and can be forged. The tool marks which IP your own system recorded.
- Gmail, Outlook.com, Yahoo, iCloud and Proton remove the sender's IP. For those senders the header
  cannot show their location; use the IP address and timezone your web form recorded.
- VPN and proxy detection catches commercial VPNs, Tor and data centres. 'Residential proxies'
  (paid exits on real home connections, including ones in the tested country) are designed to pass
  these checks and often will.
- Geolocation databases are often wrong at city level and sometimes at country level.
- Blocklist listings are evidence of past abuse from an address, not proof about this person.
- The score is a weighted count of warning signs with arbitrary weights. It ranks emails for
  review; it does not give a probability of fraud. Decide on the evidence listed, not the number.
"""


def form_row_text(row, emails_by_name=None):
    rec = row["row"]
    se = row.get("score_emails", 0)
    L = ["-" * 100,
         "FORM SUBMISSION %s (CSV line %d)   %s   score %d (form %d, emails %d)" % (
             rec["id"], rec["line"], row["level"], row["score"], row["score"] - se, se),
         "  email: %s   IP: %s" % (rec["email"] or "-", rec["ip"] or "-")]
    ip = row.get("sender_ip")
    info = row["ips"].get(ip or "", {})
    g = info.get("geo") or {}
    if g:
        L.append("  location: %s, %s, %s | %s | proxy=%s hosting=%s mobile=%s" % (
            g.get("city", ""), g.get("regionName", ""), g.get("country", ""), g.get("as", ""),
            g.get("proxy"), g.get("hosting"), g.get("mobile")))
    if info.get("geo_sources"):
        L.append("  country by source: " + ", ".join("%s=%s" % kv for kv in info["geo_sources"].items()))
    pc = info.get("proxycheck")
    if pc:
        L.append("  proxycheck: proxy=%s type=%s risk=%s" % (pc.get("proxy"), pc.get("type"), pc.get("risk")))
    if "tor_list" in info:
        L.append("  Tor exit list: %s" % ("EXIT NODE" if info["tor_list"] else "no"))
    vals = ["%s=%s" % (lab, rec[k]) for lab, k in (
        ("start", "start"), ("duration s", "duration"), ("reCAPTCHA", "recaptcha"), ("duplicate", "dup"),
        ("duplicate score", "dupscore"), ("fraud score", "fraud"), ("ballot-box stuffing", "ballot")) if rec.get(k)]
    if vals:
        L.append("  web form: " + ", ".join(vals))
    L.append("  %s: %s" % (TARGET.name, row["au_verdict"]))
    for f in sorted_findings(row):
        if f["severity"] != "info":
            L.append("  [%-8s] %s: %s" % (f["severity"].upper(), f["category"], f["title"]))
    for n in row["notes"]:
        L.append(textwrap.fill(n, width=100, initial_indent="  note: ", subsequent_indent="        "))
    if row.get("email_links"):
        L.append("  emails from the same inbox (each has its own <name>_report.txt):")
        for name in row["email_links"]:
            e = (emails_by_name or {}).get(name)
            if e is None:
                L.append("    %s" % name)
                continue
            eip = e.get("sender_ip")
            eg = (e["ips"].get(eip, {}) if eip else {}).get("geo") or {}
            qo = e.get("quote_offset")
            L.append("    %s  (email's own score %d)" % (name, e.get("score", 0)))
            L.append("      From %s | Date %s | sender IP %s" % (
                e.get("from_addr", "") or "-", e.get("date_raw", "") or "-",
                ("%s %s" % (eip, eg.get("countryCode", ""))).strip() if eip else "hidden by the provider"))
            extra = []
            if qo is not None:
                extra.append("reply-line timezone %s" % fmt_offset(qo))
            if e.get("phones"):
                extra.append("phones " + ", ".join("+" + p for p in e["phones"]))
            if e.get("body_emails"):
                extra.append("other addresses " + ", ".join(e["body_emails"]))
            if extra:
                L.append("      " + " | ".join(extra))
    return "\n".join(L)


def write_outputs(results, rows, clusters, net, out_dir, traces, form_info):
    os.makedirs(out_dir, exist_ok=True)
    for r in results:
        base = os.path.splitext(r["file_name"])[0]
        with open(os.path.join(out_dir, base + "_report.txt"), "w", encoding="utf-8") as f:
            f.write(report_text(r, net, traces.get(r["file"])) + "\n\n" + LIMITATIONS)
    if results:
        with open(os.path.join(out_dir, "summary.csv"), "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["file", "verdict", "score", "Expected Country (%s)" % TARGET.code3, "from", "reply_to", "subject", "date",
                        "date_timezone", "sender_ip", "sender_ip_country", "sender_ip_network",
                        "vpn_proxy_tor", "data_centre", "reply_line_timezone", "phones",
                        "form_submissions", "top_findings"])
            for r in sorted(results, key=lambda x: -x.get("score", 0)):
                if r["not_header"]:
                    w.writerow([r["file_name"], "NOT A HEADER"] + [""] * 16)
                    continue
                ip = r.get("sender_ip") or ""
                info = r["ips"].get(ip, {}) if ip else {}
                g = info.get("geo") or {}
                top = [f["title"] for f in sorted_findings(r) if f["severity"] in ("strong", "moderate")][:5]
                qo = r.get("quote_offset")
                w.writerow([r["file_name"], r["level"], r["score"], r["au_verdict"], r.get("from_addr", ""),
                            ";".join(r.get("reply_to", [])), r.get("subject", ""), r.get("date_raw", ""),
                            r.get("date_tz", ""), ip, g.get("countryCode", ""), g.get("as", ""),
                            info.get("anonymised", ""), g.get("hosting", ""),
                            fmt_offset(qo) if qo is not None else "", ";".join("+" + p for p in r.get("phones", [])),
                            ";".join(r.get("form_links", [])), " | ".join(top)])
    if rows:
        with open(os.path.join(out_dir, "form_summary.csv"), "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["submission_id", "csv_line", "verdict", "score", "score_from_form", "score_from_emails",
                        "Expected Country (%s)" % TARGET.code3, "email", "ip",
                        "ip_country", "ip_network", "vpn_proxy_tor", "data_centre", "mobile",
                        "recaptcha", "duplicate", "fraud_score", "duration_s", "linked_emails", "top_findings"])
            for r in sorted(rows, key=lambda x: -x.get("score", 0)):
                rec = r["row"]
                info = r["ips"].get(r.get("sender_ip") or "", {})
                g = info.get("geo") or {}
                top = [f["title"] for f in sorted_findings(r) if f["severity"] in ("strong", "moderate")][:5]
                se = r.get("score_emails", 0)
                w.writerow([rec["id"], rec["line"], r["level"], r["score"], r["score"] - se, se, r["au_verdict"], rec["email"],
                            rec["ip"] or "", g.get("countryCode", ""), g.get("as", ""),
                            info.get("anonymised", ""), g.get("hosting", ""), g.get("mobile", ""),
                            rec.get("recaptcha", ""), rec.get("dup", "") or rec.get("dupscore", ""),
                            rec.get("fraud", ""), rec.get("duration", ""),
                            ";".join(r.get("email_links", [])), " | ".join(top)])
        by_name = {r["file_name"]: r for r in results}
        with open(os.path.join(out_dir, "form_reports.txt"), "w", encoding="utf-8") as f:
            for r in sorted(rows, key=lambda x: -x.get("score", 0)):
                f.write(form_row_text(r, by_name) + "\n")
            f.write("\n" + LIMITATIONS)
    with open(os.path.join(out_dir, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(summary_text(results, rows, clusters, net, form_info) + "\n\n" + LIMITATIONS)

    def clean(o):
        if isinstance(o, dict):
            return {str(k): clean(v) for k, v in o.items()}
        if isinstance(o, (list, tuple, set)):
            return [clean(v) for v in o]
        if isinstance(o, (dt.datetime, dt.date)):
            return o.isoformat()
        return o

    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(clean({"version": VERSION, "generated": dt.datetime.now().isoformat(),
                         "country": TARGET.code, "country_checks_not_run": TARGET.limits(),
                         "network_warnings": net.warnings, "clusters": clusters,
                         "emails": results, "form": form_info, "form_submissions": rows}),
                  f, indent=1, default=str)


def summary_text(results, rows, clusters, net, form_info):
    L = ["EMAIL HEADER CHECK - SUMMARY (%d email file(s), %d form submission(s), %s)" % (
        len(results), len(rows), dt.datetime.now().strftime("%Y-%m-%d %H:%M")), ""]
    L.append("Location checks test for a sender in %s (%s)." % (TARGET.name, TARGET.code))
    for t in TARGET.limits():
        L.append(wrap("Not checked: " + t, "  "))
    L.append("")
    if not net.enabled:
        L.append("OFFLINE MODE: no IP, blocklist or reputation lookups were made.")
        L.append("")
    if rows:
        # The form export is the master list: every submission is listed, and each one's score
        # includes the evidence from emails sent from the same inbox.
        L.append("FORM SUBMISSIONS (%s: %d submissions; %d header or blank rows skipped)" % (
            os.path.basename(form_info["file"]), len(rows), form_info["skipped"]))
        L.append("  columns used: " + ", ".join("%s='%s'" % kv for kv in form_info["columns"].items()))
        infos = [r["ips"].get(r.get("sender_ip") or "", {}) for r in rows]
        geos = [i.get("geo") or {} for i in infos]
        L.append("  no IP recorded: %d | IP outside %s: %d | VPN/proxy/Tor: %d | data centre: %d" % (
            sum(1 for r in rows if not r.get("sender_ip")), TARGET.name,
            sum(1 for g in geos if g.get("countryCode") and g["countryCode"] != TARGET.code),
            sum(1 for i in infos if i.get("anonymised")),
            sum(1 for g in geos if g.get("hosting"))))
        if results:
            L.append("  submissions with at least one matching email: %d of %d" % (
                sum(1 for r in rows if r.get("email_links")), len(rows)))
        flagged = [r for r in rows if r["score"] >= 3]
        L.append("  submissions with warning signs (score 3 or more): %d of %d" % (len(flagged), len(rows)))
        L.append("  Every submission follows, most suspicious first. Score = form + email evidence.")
        for r in sorted(rows, key=lambda x: -x.get("score", 0)):
            ip = r.get("sender_ip") or "-"
            g = (r["ips"].get(ip, {}) if ip != "-" else {}).get("geo") or {}
            L.append("  %-24s %-20s score %3d | %s | IP %s %s | emails %d" % (
                ("submission " + r["row"]["id"])[:24], r["level"][:20], r["score"], r["row"]["email"] or "-",
                ip, g.get("countryCode", ""), len(r.get("email_links", []))))
            for f in [x for x in sorted_findings(r) if x["severity"] in ("strong", "moderate")][:3]:
                L.append("  %-24s   [%s] %s" % ("", f["severity"].upper(), f["title"]))
        L.append("")
    if results:
        L.append("EMAILS (supporting evidence)" if rows else "EMAILS")
    for r in sorted(results, key=lambda x: -x.get("score", 0)):
        if r["not_header"]:
            L.append("  %-40s NOT AN EMAIL HEADER" % r["file_name"][:40])
            continue
        ip = r.get("sender_ip") or "-"
        g = (r["ips"].get(ip, {}) if ip != "-" else {}).get("geo") or {}
        L.append("  %-40s %-28s score %3d | %s | IP %s %s" % (
            r["file_name"][:40], r["level"], r["score"], r.get("from_addr", ""), ip, g.get("countryCode", "")))
        if rows:
            L.append("  %-40s %s" % ("", ("submission(s) " + ", ".join(r["form_links"])) if r.get("form_links")
                                     else "MATCHES NO FORM SUBMISSION"))
        L.append("  %-40s %s: %s" % ("", TARGET.name, r["au_verdict"]))
        for f in [x for x in sorted_findings(r) if x["severity"] in ("strong", "moderate")][:4]:
            L.append("  %-40s   [%s] %s" % ("", f["severity"].upper(), f["title"]))
    if rows and results:
        orphans = [r["file_name"] for r in results if not r["not_header"] and not r.get("form_links")]
        if orphans:
            L.append("")
            L.append(wrap("EMAILS THAT MATCH NO FORM SUBMISSION (%d): %s. Their senders used an address "
                          "that no submission gave; they are not counted in any submission's score."
                          % (len(orphans), ", ".join(orphans)), "  "))
    L.append("")
    L.append("LINKS BETWEEN EMAILS AND FORM SUBMISSIONS")
    if not clusters:
        L.append("  None found." if len(results) + len(rows) > 1 else "  (needs more than one email or submission)")
    for c in sorted(clusters, key=lambda c: SEVERITY_RANK[c["severity"]]):
        L.append("  [%s] %s" % (c["severity"].upper(), c["title"]))
        L.append(wrap(c["detail"], "        "))
        L.append(wrap("Involves: " + ", ".join(c["files"]), "        "))
    if net.warnings:
        L.append("")
        L.append("LOOKUP PROBLEMS (results from these services are missing)")
        for w in net.warnings:
            L.append(textwrap.fill(w, width=100, initial_indent="  - ", subsequent_indent="    "))
    return "\n".join(L)


# ----------------------------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------------------------
def find_inputs(path):
    if os.path.isfile(path):
        return [path]
    files = []
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        if name.startswith(".") or not os.path.isfile(full):
            continue
        ext = os.path.splitext(name)[1].lower()
        if ext == ".msg":
            print("  skipping %s: Outlook .msg files are binary. Save the header as text (see README)." % name)
        elif ext in TEXT_EXTS:
            files.append(full)
    return files


def load_api_keys():
    keys = {}
    for name in ("ABUSEIPDB_API_KEY", "IPQS_API_KEY", "PROXYCHECK_API_KEY"):
        if os.environ.get(name):
            keys[name] = os.environ[name].strip()
    p = os.path.join(SCRIPT_DIR, "api_keys.txt")
    if os.path.isfile(p):
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip().upper(), v.strip()
                if v and k not in keys:
                    keys[k] = v
    return keys


def clean_path(p):
    """Tidy a path typed or dragged into a terminal (quotes, macOS backslash escapes).

    The macOS Terminal puts a backslash before every character the shell treats as special
    when a file is dragged in: spaces, but also commas, parentheses, apostrophes, ampersands
    and others. Qualtrics names its exports like "Survey_November 29, 2026_10.15.csv", and a
    second download of a file gets " (1)" added, so all of these escapes must be undone."""
    p = p.strip().strip('"').strip("'").strip()
    if os.name != "nt" and "\\" in p and not os.path.exists(os.path.expanduser(p)):
        # Backslash is a path separator on Windows, so only undo escapes elsewhere, and only
        # when the path as typed does not exist (a real backslash in a file name is legal).
        p = re.sub(r"\\(.)", r"\1", p)
    return p


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Check emails and web form submissions for signs of a fake or hidden sender.")
    ap.add_argument("path", nargs="?", help="email file (.txt/.eml) or a folder of them")
    ap.add_argument("--form", help="web form export (.csv) with each submission's IP address")
    ap.add_argument("--originals", help="your own sent email(s) that people replied to (file or folder); "
                                        "used to work out each replier's timezone")
    ap.add_argument("--country", help="two-letter ISO 3166 code of the country the location checks "
                                      "test for (default AU, Australia)")
    ap.add_argument("--offline", action="store_true", help="no internet lookups")
    ap.add_argument("--traceroute", action="store_true", help="also run traceroute to each email sender IP (slow)")
    ap.add_argument("--no-downloads", action="store_true", help="skip downloading the Tor and disposable-domain lists")
    ap.add_argument("--out", help="folder for the reports (default: next to the input)")
    ap.add_argument("--timeout", type=float, default=12.0, help="seconds to wait for each web lookup (default 12)")
    args = ap.parse_args(argv)

    global TARGET
    path, form_path, originals_path, country = args.path, args.form, args.originals, args.country
    if path and not form_path and os.path.splitext(clean_path(path))[1].lower() == ".csv":
        path, form_path = None, path  # a form export dragged onto the launcher
    if not path and not form_path:
        print("Email header checker %s" % VERSION)
        if not country:
            country = input("Type the two-letter code of the country the senders should be in "
                            "(or just press Enter for AU, Australia):\n> ").strip()
        form_path = clean_path(input("Drag the web form export (.csv) here and press Enter. Every "
                                     "submission in it is checked (or just press Enter to skip):\n> "))
        path = clean_path(input("Drag an email file or a folder of emails here and press Enter. "
                                "They add evidence to the submissions (or just press Enter to skip):\n> "))
        if path:
            originals_path = clean_path(input("Drag the email you sent that people replied to "
                                              "(or just press Enter to skip):\n> "))
    try:
        TARGET = Target(country or "AU")
    except ValueError as e:
        print("Country: %s" % e)
        return 2
    print("Location checks test for a sender in %s (%s)." % (TARGET.name, TARGET.code))
    for t in TARGET.limits():
        print(wrap("Not checked: " + t, "  "))
    files = []
    if path:
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(path):
            print("Not found: %s" % path)
            return 2
        files = find_inputs(path)
        if not files:
            print("No .txt or .eml files found in %s" % path)
    records, form_info = [], None
    if form_path:
        form_path = os.path.abspath(os.path.expanduser(form_path))
        if not os.path.isfile(form_path):
            print("Form export not found: %s" % form_path)
            if os.path.isdir(form_path):
                print("  That is a folder. Drag the .csv file itself, not the folder that holds it.")
            return 2
        if form_path.lower().endswith(".zip"):
            print("Form export is a .zip file: %s" % form_path)
            print("  Qualtrics downloads its exports zipped. Double-click the .zip to unzip it, "
                  "then drag the .csv file inside it.")
            return 2
        records, cols, skipped = load_form(form_path)
        form_info = {"file": form_path, "columns": cols, "skipped": skipped}
        print("Form: %d submissions read from %s; columns used: %s" % (
            len(records), os.path.basename(form_path), ", ".join("%s='%s'" % kv for kv in cols.items()) or "none"))
        if "ip" not in cols:
            print("  No IP-address column was found. Re-export with IP addresses included (see README).")
    if not files and not records:
        print("Nothing to check.")
        return 2

    net = Net(enabled=not args.offline, timeout=args.timeout, keys=load_api_keys(),
              downloads=not args.no_downloads)
    if net.enabled:
        print("Checking internet access...")
        if net.records("example.com", "A") is None:
            print("  No internet access to the lookup services: continuing in offline mode.")
            net.enabled = False
        else:
            print("  OK. Optional keys loaded: %s" % (", ".join(sorted(net.keys)) or "none (see api_keys.txt)"))
            print("  Downloading reference lists (Tor exits, disposable domains)...")
            net.tor_exits()
            net.disposable()

    results = []
    for i, p in enumerate(files, 1):
        print("[%d/%d] reading %s" % (i, len(files), os.path.basename(p)))
        try:
            results.append(analyse_offline(p, net))
        except Exception as e:
            results.append({"file": p, "file_name": os.path.basename(p), "not_header": True,
                            "notes": ["Could not analyse this file: %s" % e], "findings": [], "au": [], "ips": {}})
    infer_quote_offsets(results, load_originals(originals_path))

    durations = [d for d in (_to_float(r.get("duration")) for r in records) if d is not None and d > 0]
    median_dur = statistics.median(durations) if len(durations) >= 5 else None
    rows = [form_row_result(rec, form_path, net, median_dur) for rec in records]

    traces = {}
    if net.enabled:
        all_ips = sorted({ip for r in results + rows for ip in r["ips"]})
        print("Locating %d IP address(es)..." % len(all_ips))
        geo = ipapi_batch(net, all_ips)
        for i, r in enumerate(results, 1):
            if r["not_header"]:
                continue
            print("[%d/%d] checking IPs, blocklists and reputation for %s" % (i, len(results), r["file_name"]))
            analyse_online(r, net, geo)
            if args.traceroute and r.get("sender_ip"):
                print("      traceroute to %s (up to 4 minutes)..." % r["sender_ip"])
                hops, raw = run_traceroute(r["sender_ip"])
                path_cc = []
                if hops:
                    hop_ips = [h[1] for h in hops if h[1] and is_public(h[1])]
                    hg = ipapi_batch(net, hop_ips)
                    for h in hop_ips:
                        cc = (hg.get(h) or {}).get("countryCode", "?")
                        if not path_cc or path_cc[-1] != cc:
                            path_cc.append(cc)
                traces[r["file"]] = {"raw": raw, "country_path": " -> ".join(path_cc) or "(no public hops answered)"}
        if rows:
            print("Checking %d form submission(s)..." % len(rows))
            analyse_form_online(rows, net, geo)
    everything = [r for r in results if not r["not_header"]] + rows
    clusters = correlate(everything) if len(everything) > 1 else []
    for r in everything:
        score(r)  # form rows need a verdict before their findings are linked to emails
    # Each email's own evidence, kept before link_form adds form evidence to it, so that the fold
    # below copies only the email's evidence into its sender's submission.
    native = {id(r): (list(r["findings"]), list(r["au"])) for r in results if not r["not_header"]}
    link_form(results, rows)
    fold_emails_into_submissions(results, rows, native, emails_supplied=bool(native))
    for r in everything:
        score(r)

    base = path if path and os.path.isdir(path) else os.path.dirname(path or form_path)
    out_dir = args.out or os.path.join(base, "header_check_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
    write_outputs(results, rows, clusters, net, out_dir, traces, form_info)
    print()
    if len(results) == 1 and not rows:
        print(report_text(results[0], net, traces.get(results[0]["file"])))
    else:
        print(summary_text(results, rows, clusters, net, form_info))
    print()
    print("Reports saved in: %s" % out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
