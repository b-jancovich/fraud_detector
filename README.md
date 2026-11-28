# Email header checker

This program checks whether the people who email you, or who submit a web form, are where they say
they are and who they say they are. Its location checks test one claim: that the sender is in one
country, which you choose when you run it (Australia unless you choose another; see section
"Choose the country"). It reads three kinds of evidence and reports what each says about the
sender:

1. **A web form export** (a CSV file). Most form and sign-up platforms record the IP address (the
   numeric internet address of the connection) of everyone who submits the form, so this is
   usually the strongest location evidence available.
2. **The email header**, the block of routing and technical lines that every email carries above
   its visible text. It shows the route the message took and the settings of the sender's mail
   program.
3. **The email text**, when the whole email is saved. It holds the reply line ("On Tue, 10 Nov 2026
   at 09:15, … wrote:"), phone numbers, links and other addresses the sender typed.

For each email and each form submission, the program tests three questions:

1. Where is the sender? It locates the IP address and compares it with timezones, language
   settings, character sets and phone numbers.
2. Is the sender hiding? It looks for VPNs, proxies, Tor, data-centre connections, disposable
   addresses and alias-forwarding services.
3. Has this sender been reported? It checks IP addresses, domains and email addresses against
   public spam and abuse databases.

It then links the emails and form submissions to each other: two "different" people who share one
IP address, one inbox, one phone number or one contact address are reported, and every email is
joined to the form submission from the same inbox.

**The form export is the master list.** Each submission in the CSV file is one person to check,
and the report covers every submission, including those with no warning signs and those that
gave neither an IP address nor an email address. Emails are supporting evidence: the findings
from every email sent from a submission's inbox are added to that submission's report and score.
A finding that appears in several of one person's emails counts once. An email whose sender
addresses match no submission is reported separately and adds to no submission's score; its
sender may have used another address on the form. Without a form export, the program checks the
emails on their own, as before.

## What it cannot do

Read this section before acting on a result.

**Most web-mail hides the sender's IP address.** Gmail, Outlook.com, Yahoo, iCloud and Proton remove
the IP address of the person's computer or phone before the message leaves their servers. For these
senders the header shows only the provider's own servers, and the report says "the sender's own IP
address is not in this header". The program works around this in two ways. First, when a web form
export is supplied, it takes the IP address the form recorded for the same inbox and reports that
evidence inside the email's report. Second, when the whole email and the email it replies to are
supplied, it works out the timezone of the sender's display clock from the reply line (see section
"Checks performed"). Without either, location is judged only from the weaker header clues.

**Residential proxies defeat VPN detection.** A residential proxy is a paid service that routes
traffic through real home internet connections, including ones in the country being tested. These
connections look like ordinary home users to every database the program uses, and we expect most
of them to pass undetected, both in emails and in form submissions. A clean result therefore does
not prove that the sender is in that country.

**Parts of a header can be forged.** Each server that handles a message adds a Received line on
top of the header. Only the lines your own mail system added are certain to be genuine; lines below
them were written by servers outside your control. The program marks the hop where the message
entered your mail system and says whether the sender IP came from a trustworthy line.

**Timezones and phone numbers can be explained innocently.** A traveller, a recent migrant or a
person who never changed a default setting can show a foreign timezone or phone number. These
clues are graded moderate, not strong, for that reason.

**Databases make mistakes.** Commercial IP geolocation is often wrong at city level and sometimes at
country level. A blocklist listing records past abuse from an address, and addresses change hands,
so a listing is evidence about the address and not proof about the person.

**The score is a ranking aid, not a probability.** Each finding is graded strong (6 points),
moderate (3), weak (1) or information only (0), and the points are summed. A higher score means more
warning signs. The point values and the verdict thresholds (3, 6 and 12 points) were set by
judgement and are not calibrated against known fraud cases. Use the score to decide which emails
and submissions to read first, then decide on the findings listed in each report.

## Requirements

The program needs Python 3.8 or newer. Python is free, and the program uses only its standard
library, so no extra packages are installed. Internet access is needed for the lookups; without it,
the program still analyses the text of the files.

- **Windows:** install Python from <https://www.python.org/downloads/>. In the installer, tick
  "Add python.exe to PATH".
- **macOS:** open Terminal and type `python3 --version`. If it prints a version of 3.8 or newer,
  nothing more is needed. If macOS offers to install the command-line developer tools, accept if
  you have an administrator password. Python from <https://www.python.org/downloads/> also works;
  if you use it, run "Install Certificates.command" in Applications > Python 3.x once, or the
  secure web lookups will fail. Both of these routes ask for an administrator password.
- **macOS without an administrator password** (for example, a Mac managed by your organisation):
  first look in the Self Service app, if the Mac has one, for Python or the command-line developer
  tools. If neither is there, ask your IT team, or install a Python into your own home folder,
  which needs no password, if your organisation allows it. One way is the `uv` tool
  (<https://docs.astral.sh/uv/>): in Terminal, type
  `curl -LsSf https://astral.sh/uv/install.sh | sh`, then `~/.local/bin/uv python install 3.13`.
  `run_mac.command` finds a Python installed this way in `~/.local/bin` by itself.

## Prepare the input files

**Emails: save the whole email, not only the header.** Save one email per file, as `.eml` (or
`.txt`), and put several files in one folder. A whole `.eml` file gives the program the message
text as well as the header.

- **Gmail (web):** open the email, select the three-dot menu, then "Show original", then
  "Download original".
- **Outlook on the web, or the new Outlook for Windows:** open the email, select the three-dot
  menu, then Save as (or Download > Download as EML). This is the best route for Microsoft 365
  mailboxes.
- **Classic Outlook (desktop, Windows):** it saves only `.msg` files, which this program cannot
  read. Use Outlook on the web instead. If that is not possible, open the email, select
  File > Properties, copy the "Internet headers" box into a text file, and accept that the message
  text clues are lost. Do not paste a "Save As text" copy of the message under the headers: its own
  From and Sent lines would be misread as a second sender and as a reply line.
- **Apple Mail:** open the email, select File > Save As, and choose "Raw Message Source".
- **Thunderbird:** open the email, select File > Save As > File, and save as `.eml`.

**Your original email (optional).** If people replied to an email you sent, save that email too,
from your Sent folder, in the same way. The program compares the time shown in each reply line with
the exact time you sent it, which gives the replier's timezone.

**Web form export (the master list).** Export all the submissions as a CSV file with IP addresses
included. The program finds the IP address and email columns by their names or, failing that, by
their contents, so most platforms work. Qualtrics exports are recognised in full: export as CSV
with "Download all fields" ticked, and the export then includes `IPAddress`, `RecipientEmail` and,
if bot and duplicate detection are switched on, `Q_RecaptchaScore` and the `Q_RelevantID…` scores.
In an anonymous-link survey `RecipientEmail` is empty; the program then uses the column whose
contents are email addresses, such as the question that asked for one. Check the "columns used"
line in the summary to confirm that it chose the right column, because emails are matched to
submissions through it. Submissions whose IP address was removed by an anonymising setting can
still be matched by email, but cannot be located.

## Run the program

### Windows

1. Double-click `run_windows.bat`.
2. When asked, type the two-letter code of the country the senders should be in and press Enter
   (or press Enter for Australia).
3. When asked, drag the web form CSV file into the window and press Enter (or press Enter to skip).
4. When asked, drag the email file or folder into the window and press Enter (or press Enter to
   skip).
5. When asked, drag your original email into the window and press Enter (or press Enter to skip).
6. Read the summary, then open the report folder named in the last line.

Dragging an email folder or a form CSV file onto `run_windows.bat` checks it for Australia without
the questions.

### macOS

None of these steps needs an administrator password.

1. Open Terminal, type `bash ` (with a space after it), drag `run_mac.command` into the window,
   and press Enter. This route works whatever the file's permissions are, and macOS does not
   block it.
2. Answer the four questions as in Windows steps 2 to 5.
3. Read the summary, then open the report folder named in the last line.

Double-clicking `run_mac.command` also works, but only if the file is marked as executable. If
macOS says the file "could not be executed because you do not have appropriate access
privileges", it is not marked: open Terminal in this folder and type `chmod +x run_mac.command`
once. If macOS then says it cannot check the file for malicious software, use step 1 instead.

### Command line (both systems)

```text
python3 email_fraud_check.py emails_folder --form export.csv --originals sent_message.eml   (macOS)
py -3 email_fraud_check.py emails_folder --form export.csv --originals sent_message.eml     (Windows)
```

| Option | Effect |
| --- | --- |
| `--country CC` | Test for a sender in country `CC`, a two-letter ISO 3166 code such as `NZ`, `GB` (or `UK`) or `US`. Default `AU`, Australia. |
| `--form FILE` | The web form export (CSV): the list of submissions to check. The emails add evidence to them. A `.csv` file given in place of the email folder is read as the form export. |
| `--originals PATH` | Your own sent email(s) that people replied to (file or folder). |
| `--offline` | Analyse the files only; send nothing over the internet. |
| `--traceroute` | Also trace the network path from your computer to each email's sender IP. Slow (up to 4 min per address). |
| `--out DIR` | Write the reports to `DIR` instead of a new folder beside the input. |
| `--no-downloads` | Skip downloading the Tor exit list and the community disposable-domain list. |
| `--timeout S` | Seconds to wait for each web lookup (default 12). |

### Choose the country

The location checks test whether each sender is in one country. Australia is the default. To
test for another country, give its two-letter ISO 3166 code with `--country`, or type it at the
first question. The program checks every location clue against that country, but it holds less
data for countries other than Australia, so some checks run with less detail and some do not run:

| Check | Australia | Any other country |
| --- | --- | --- |
| IP geolocation, Microsoft hosting region, email country domain | yes | yes |
| International phone numbers | yes | yes |
| Local mobile format (04xx), local ISP mail domains (BigPond, Optus and others), form latitude/longitude box | yes | not run |
| Timezone offsets, including daylight-saving dates | hand-written rules | IANA timezone database; not run without it |
| Mail-program language, reply-line language, character sets | yes | yes, if the country is in the C library's locale list |

The IANA timezone database is the public record of every timezone's offsets and daylight-saving
dates, kept by the Internet Assigned Numbers Authority. It is built into macOS and Linux. On Windows, install it once with
`py -3 -m pip install tzdata`. Without it the timezone check does not run, and the program says so.
Every report and the summary list the checks that did not run for the chosen country.

Two of these sources have limits. First, dialling codes that several countries share count for all
of them: +1 counts for the United States, Canada and the Caribbean members of the North American
plan, and +61 counts for Australia, Christmas Island and the Cocos Islands. Second, the languages of
a country come from the C library's locale list, which Python ships. That list records the
locales C libraries support, not a census of the languages people use, so it can include minority
languages. This use of the list is our own choice; we know of no published source that uses it
this way.

The verdict for any country other than Australia has not been tested on real emails.

## Read the results

The program writes a folder named `header_check_<date>_<time>` beside the input. It holds:

- one `<name>_report.txt` per email, with the verdict, every finding and its explanation, the route
  the message took, the clues in the message text, the linked form submissions, and the raw result
  of every lookup;
- `form_reports.txt`, one report for every form submission, most suspicious first, with the
  evidence from that person's emails and a short description of each email;
- `summary.txt`, which lists every form submission, then the emails as supporting evidence, the
  emails that match no submission, and the links found between them;
- `summary.csv` and `form_summary.csv`, the same rankings as spreadsheets. In
  `form_summary.csv`, `score_from_form` and `score_from_emails` split each submission's score
  between the form's own evidence and the evidence from its emails;
- `results.json`, every result in machine-readable form.

Each report gives two verdicts. The overall verdict sums the graded findings, as described in section
"What it cannot do". The country verdict, headed with the name of the chosen country, counts
location clues only: "consistent" means some clues point to that country and none point away;
"inconsistent" means some clues point away and none point to it; "mixed" means both;
"undetermined" means there was no location clue.

## Checks performed

**Form submissions.** Each recorded IP address goes through the same location, anonymisation and
reputation checks as an email's sender IP (described below). The platform's own fraud fields are
read where present, using the thresholds Qualtrics documents: a reCAPTCHA score below 0.5 (the score
runs from 0 to 1, higher meaning more likely human) suggests a bot; `Q_RelevantIDDuplicate` = true
or a duplicate score of 75 or more (0 to 100, higher is worse) means the same device submitted
before; a fraud score of 30 or more (0 to 100, higher is worse) means likely fraud. A submission
completed in under a third of the median completion time is graded weak; that cut-off is a common
rule of thumb, chosen without calibration. The platform's latitude and longitude, which it derives
from the IP address, are tested against a rough box around Australia and counted as one more
location source, not as independent evidence. This test runs only when the chosen country is
Australia. Each form submission is joined to any email from the
same inbox, and its strong and moderate findings are copied into that email's report. In the
other direction, every finding and location clue of each such email is added to the submission,
marked "Email evidence", once per finding however many emails show it. A check on an address
that the form and the email share (for example a disposable-mail domain) counts once, not twice.

**Message text.** Only the sender's own text is examined; the quoted earlier message is cut off
first, so your own phone number or signature in a quote is never mistaken for the sender's. The
program reads phone numbers written with an international code (+234 is Nigeria, +61 Australia)
and, when the chosen country is Australia, Australian mobile numbers (04xx xxx xxx), WhatsApp links, other email addresses the sender
asks you to use, links to shortened or blocklisted domains, requests to move to WhatsApp or
Telegram, the language of the reply line ("a écrit" is French), language tags in the HTML, and the
device signature ("Get Outlook for Android").

**Reply-line timezone.** This method is unconventional, and we know of no published source for it.
When a person replies, their mail program writes the time the original email was sent, converted
to the replier's own display timezone ("Sent: Monday, November 9, 2026 11:15 PM"). The program
looks up the original by its Message-ID (from the email you supplied with `--originals`, or from
any other email in the folder), takes its exact UTC send time, and subtracts. In other words, if
you sent at 22:15 UTC and the reply line shows 23:15, the replier's clock is set to +0100. Shown
times omit the seconds, and real timezones are whole multiples of 15 min, so an offset is accepted
only if it lies within 2 min of a 15-min multiple between −12 h and +14 h. A VPN does not change
this clue, because it comes from the account's clock setting, not its connection. It was tested
here on constructed examples only, not on real fraudulent emails.

**Route and sender IP.** Every Received line is parsed into a hop: which server handed the message
to which, with what protocol, at what time. Hops through large providers (Google, Microsoft, Yahoo,
Apple and others) are identified by their published address ranges or by reverse DNS, the name an
address's owner registers for it, and are excluded, because their location says nothing about the
sender. The sender IP is the first remaining address, or one stated in a header such as
X-Originating-IP. Time-stamps that run backwards by more than 5 min, server names such as
"localhost" or "DESKTOP-1234" on a delivering hop, and provider names that reverse DNS does not
confirm are reported as signs of a forged or improvised route.

**Location.** The sender IP is located by up to seven sources (ip-api.com, ipwho.is,
proxycheck.io, Microsoft's own verdict in the header, the web form, and AbuseIPDB and
IPQualityScore when keys are given), and its owner is looked up in the regional internet registry
(RDAP). The UTC offset in the Date line, and the reply-line offset when available, are compared
with the chosen country's timezones on the email's date, including the daylight-saving calendar.
For Australia the rules are written into the program: +1100 is used only by eastern Australian
states between the first Sunday of October and the first Sunday of April, so +1100 in July points
to the Solomon Islands, Vanuatu, New Caledonia or eastern Russia. For other countries the offsets
come from the IANA timezone database, and an offset the country uses only at another time of year
counts against it in the same way. The Date offset is also compared with the timezone of the
sender IP or of the linked form submission's IP. Language tags (en-AU against, for example, en-IN)
are read; plain English, en-US and en-GB count against no country, because they are common
software defaults. Character sets tied to a region (for example Cyrillic windows-1251) are flagged
unless one of their languages is used in the chosen country. For Outlook.com and Microsoft 365 senders, the mailbox hosting
region in the Message-ID (for example `ausprd`, Australia, or `indprd`, India) is a weak clue.

**Anonymisation.** IP addresses are tested against the Tor Project's exit-node list, the dan.me.uk
Tor list, proxy and VPN flags from ip-api.com, proxycheck.io and IPQualityScore, the DroneBL and
EFnet open-proxy lists, and data-centre flags. A VPN alone is not a sign of fraud: many legitimate
users run one, including young Australians who use VPNs to reach social media. A commercial VPN
or a data-centre address on the person's own device is therefore graded weak (1 point), below the
first verdict threshold, so it never raises a verdict by itself. Its real effect is to hide the
person's location: the program then treats the IP's location as the VPN's choice, not the
person's, and counts it neither for nor against the chosen country. Tor (strong) and addresses
on open-proxy blocklists (moderate) keep their grades, because those are records of abuse or of
deliberate concealment rather than an ordinary consumer VPN. Addresses are tested against a community list of
disposable-mail domains (10,459 domains, including the built-in list, when tested in November
2026), alias forwarders (Apple Hide My Email, DuckDuckGo, Firefox Relay, SimpleLogin, addy.io,
Proton Pass) and anonymity-focused providers (Proton, Tuta and others). The last group is graded
weak, because many legitimate users choose these providers for privacy.

**Reputation.** IP addresses are checked against twelve DNS blocklists, including Spamhaus,
SpamCop and Barracuda, and against StopForumSpam, a database of IPs and addresses used for fake
sign-ups on websites. Each blocklist is first queried with its published test entry; if that test
fails from your network, listings from that list are marked unverified. Email addresses are
checked against StopForumSpam (only an MD5 hash, a one-way fingerprint of the address, is sent)
and, with a key, IPQualityScore. Business domains are checked for a mail server, SPF and DMARC
records (published rules that say which servers may send for a domain), registration date (domains
under 30 days old are graded strong) and the Spamhaus, SURBL and URIBL domain blocklists.

**Identity and integrity.** The program reads the SPF, DKIM and DMARC results your own mail system
recorded; a DMARC failure means the From address was probably forged. It flags a Reply-To that
diverts answers to another domain, a display name that contains a different address, mixed
alphabets or punycode in addresses (used to imitate other addresses), missing Message-ID or Date
lines, script and bulk-mailing software (PHPMailer, Microsoft CDO and others), PHP-script headers
from web servers, and spam verdicts written by Microsoft 365 or SpamAssassin.

**Links between emails and form submissions.** Addresses are reduced to the inbox they deliver
to: Gmail ignores dots and anything after a "+", and most providers ignore "+tags", so
`j.ohn.smith@gmail.com` and `johnsmith+signup@gmail.com` reach one inbox. Several spellings among
the emails, or among the form submissions, are reported as one person; one spelling in an email
and another in that person's form submission is not, because that is ordinary. The program also
reports the same email submitting the form more than once, and different senders or submissions
that share an IP address, an address block (the same first three numbers of an IPv4 address), a
VPN or hosting network, a Reply-To address, a phone number, a contact address, a composing machine
named in the Message-ID, or an unusual mail program. Shared IPs are graded lower for mobile
networks, because mobile carriers place many customers behind one address, and households and
workplace networks share addresses too.

## Privacy: what leaves your computer

The program sends the IP addresses and domains it finds to the services named in section "Checks
performed", and an MD5 hash of each email address to StopForumSpam. Your own address and the email
text are never sent. Free ip-api.com lookups travel over unencrypted HTTP, because that service
offers HTTPS only on paid plans. Blocklist queries use your computer's normal DNS resolver, as the
blocklists require. To send nothing at all, use `--offline`.

The IP addresses in a web form export are personal information, and genuine users are among them.
Before checking an export online, confirm that your privacy obligations allow IP addresses to be
checked with external services. If they do not, `--offline` still runs every check that needs no
lookup: email-address checks, platform fraud fields, duplicate inboxes and shared IP addresses
between submissions.

## Optional API keys

Three services give more checks with a free account. Paste the keys into `api_keys.txt`, beside
the program, and keep that file private.

- AbuseIPDB (<https://www.abuseipdb.com/register>, 1,000 checks per day free): community abuse
  reports and an abuse confidence from 0% to 100%, where higher means more certainly abusive.
- IPQualityScore (<https://www.ipqualityscore.com/create-account>, about 1,000 checks per month
  free): VPN and proxy detection, and email checks for disposable, leaked or recently abusive
  addresses. Its fraud score runs from 0 to 100; higher is worse.
- proxycheck.io (<https://proxycheck.io/>, 1,000 checks per day free with a key). Without a key
  the program stops using it after 90 addresses per run, to stay inside the keyless limit of about
  100 per day.

ip-api.com allows 45 requests per minute; the program sends its addresses in batches of up to 100
to stay inside that limit.

## Other evidence worth collecting

We suggest two controls outside this program, neither of which was tested as part of it. Where a
payment or delivery is involved, requiring a local bank account and a local mobile number raises
the cost of posing as a local from overseas. Switching on the form platform's bot and duplicate
detection adds the fraud fields described in section "Checks performed" to future exports.

## Files

| File | Purpose |
| --- | --- |
| `email_fraud_check.py` | The program (Windows, macOS and Linux). |
| `run_windows.bat` | Double-click or drag-and-drop launcher for Windows. |
| `run_mac.command` | Double-click launcher for macOS. |
| `api_keys.txt` | Optional API keys. |

## Licence

MIT.
