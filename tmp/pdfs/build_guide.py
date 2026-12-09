from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    Preformatted, PageBreak, KeepTogether,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'output' / 'pdf' / 'Moser-Baer-Token-Script-User-Guide.pdf'
OUT.parent.mkdir(parents=True, exist_ok=True)
FONT = Path('C:/Windows/Fonts')
for name, filename in [('Body', 'arial.ttf'), ('BodyBold', 'arialbd.ttf'), ('Mono', 'consola.ttf')]:
    pdfmetrics.registerFont(TTFont(name, str(FONT / filename)))
pdfmetrics.registerFontFamily('Body', normal='Body', bold='BodyBold', italic='Body', boldItalic='BodyBold')

NAVY = colors.HexColor('#16324B')
TEAL = colors.HexColor('#087E8B')
INK = colors.HexColor('#243746')
MUTED = colors.HexColor('#526574')
PALE = colors.HexColor('#EFF6F7')
RULE = colors.HexColor('#D9E3E8')
CODE_BG = colors.HexColor('#F3F5F7')
W = A4[0] - 100

styles = {
    'title': ParagraphStyle('Title', fontName='BodyBold', fontSize=24, leading=28, textColor=NAVY, spaceAfter=8),
    'subtitle': ParagraphStyle('Subtitle', fontName='Body', fontSize=10, leading=14, textColor=MUTED, spaceAfter=13),
    'h': ParagraphStyle('Heading', fontName='BodyBold', fontSize=12, leading=16, textColor=TEAL, spaceBefore=12, spaceAfter=6),
    'body': ParagraphStyle('Body', fontName='Body', fontSize=10, leading=14.4, textColor=INK, spaceAfter=6),
    'small': ParagraphStyle('Small', fontName='Body', fontSize=9, leading=12.8, textColor=MUTED, spaceAfter=5),
    'cell': ParagraphStyle('Cell', fontName='Body', fontSize=9.2, leading=12.5, textColor=INK),
    'cellhead': ParagraphStyle('CellHead', fontName='BodyBold', fontSize=9.1, leading=12.4, textColor=colors.white),
    'code': ParagraphStyle('Code', fontName='Mono', fontSize=9, leading=12, textColor=NAVY, spaceAfter=0),
    'callout': ParagraphStyle('Callout', fontName='Body', fontSize=9.5, leading=13.5, textColor=NAVY),
}
story = []


def para(text, style='body'):
    return Paragraph(text, styles[style])


def add(text, style='body'):
    story.append(para(text, style))


def heading(text):
    add(text, 'h')


def title(text, sub):
    add(text, 'title')
    add(sub, 'subtitle')


def code(text):
    lines = text.strip('\n').splitlines()
    for line in lines:
        assert pdfmetrics.stringWidth(line, 'Mono', 9) < W - 24, line
    block = Table([[Preformatted('\n'.join(lines), styles['code'])]], colWidths=[W])
    block.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), CODE_BG),
        ('BOX', (0, 0), (-1, -1), 0.5, RULE),
        ('LEFTPADDING', (0, 0), (-1, -1), 12),
        ('RIGHTPADDING', (0, 0), (-1, -1), 12),
        ('TOPPADDING', (0, 0), (-1, -1), 9),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
    ]))
    story.append(block)
    story.append(Spacer(1, 7))


def callout(text):
    box = Table([[para(text, 'callout')]], colWidths=[W])
    box.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), PALE),
        ('LINEBEFORE', (0, 0), (0, -1), 3, TEAL),
        ('LEFTPADDING', (0, 0), (-1, -1), 11),
        ('RIGHTPADDING', (0, 0), (-1, -1), 11),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(box)
    story.append(Spacer(1, 5))


def table(headers, rows, widths):
    data = [[para(h, 'cellhead') for h in headers]]
    data += [[para(c, 'cell') for c in row] for row in rows]
    t = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), NAVY),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F7F9FA')]),
        ('LINEBELOW', (0, 0), (-1, 0), 0.5, NAVY),
        ('LINEBELOW', (0, 1), (-1, -1), 0.35, RULE),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 9),
        ('RIGHTPADDING', (0, 0), (-1, -1), 9),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 6))


def page(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(TEAL)
    canvas.setLineWidth(3)
    canvas.line(50, A4[1] - 33, A4[0] - 50, A4[1] - 33)
    canvas.setFont('BodyBold', 8)
    canvas.setFillColor(TEAL)
    canvas.drawString(50, A4[1] - 52, 'MOSER BAER TOKEN  /  SCRIPT USER GUIDE')
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.5)
    canvas.line(50, 39, A4[0] - 50, 39)
    canvas.setFont('Body', 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(50, 25, 'Windows PowerShell | Based on the supplied scripts | 26 November 2026')
    canvas.drawRightString(A4[0] - 50, 25, f'{doc.page} / 5')
    canvas.restoreState()


# PAGE 1
title('Set up and create the CA', 'Start here. If a valid root-ca entry already exists on the token, skip step 3.')
add('This guide shows how to generate a user private key on a Moser Baer token, issue a certificate with your private root CA, and install the certificate on that token.')

heading('Before you start')
add('Use Windows PowerShell 5.1+ or PowerShell 7, a full JDK 17+ on PATH, the connected token, and its installed PKCS#11 driver. Java and the driver must have matching bitness. Keep all supplied <b>.ps1</b>, <b>.psm1</b> and <b>.java</b> files together.')
add('The default driver is C:\\Windows\\System32\\aetpkss1.dll; the default slot list index is 0. Use the vendor token USER PIN when a script prompts for it.', 'small')

heading('1. Open PowerShell in the project folder')
code('Set-Location "C:\\path\\to\\moserbaer-token-test"\nGet-Command java, keytool')
add('Replace the example path with the folder containing the scripts. Run all commands in this guide from that folder.', 'small')

heading('2. Check the connected token')
code('.\\run.ps1 -Check')
add('Expect a message starting with <b>Ready:</b>. This check does not ask for a PIN or create keys.')

heading('3. Create the root CA once')
code('.\\run.ps1 -CommonName "Organisation Root CA" -Alias root-ca')
add('Enter the token USER PIN. The script creates the CA key and certificate on the token and saves public copies as <b>output\\root-ca.pem</b> and <b>output\\root-ca.cer</b>.')
callout('<b>Keep using the existing CA.</b> Do not run CA creation for every person. The default CA validity is 3,650 days. Its private key stays on the token.')

heading('Which script should I use?')
table(['Script', 'Use it to'], [
    ('run.ps1', 'Check the token or create the root CA once.'),
    ('new-token-certificate.ps1', 'Create a user key and install its certificate on the token.'),
    ('sign-csr.ps1', 'Sign a CSR supplied from another key location.'),
    ('test.ps1', 'Run software-only tests without accessing the token.'),
], [180, W - 180])

# PAGE 2
story.append(PageBreak())
title('Create a user certificate', 'Main workflow: generate the private key and install the certificate on the token.')
callout('<b>One-token workflow:</b> the CA key and user key must be on the same selected token. This command does not provision a second token. It creates a separate user entry alongside root-ca.')

heading('4. Generate and install an email-signing certificate')
add('Replace the sample alias, email address and name with the person\'s details. Confirm their identity and email address before issuing the certificate.')
code('.\\new-token-certificate.ps1 `\n  -Alias person -IssuerAlias root-ca `\n  -Profile Email -Identity "person@example.com" `\n  -CommonName "Person One" -Name person-token')
add('Copy the whole command block. The PowerShell backtick (<font name="Mono">`</font>) must be the last character on each continued line.', 'small')
add('Enter the <b>token USER PIN</b>. The script performs these steps automatically:')
add('1. Generates an RSA private key directly on the token, marked sensitive and non-exportable.<br/>2. Creates a CSR and signs it using the existing root-ca key.<br/>3. Installs the verified certificate under the user alias.<br/>4. Checks that the installed certificate matches the token private key.')

heading('Values you change most often')
table(['Parameter', 'Meaning / example'], [
    ('-Alias', '<b>person</b>: the user key entry on the token. Use a new alias for a new user.'),
    ('-IssuerAlias', '<b>root-ca</b>: the existing CA entry. It must differ from the user alias.'),
    ('-Identity', '<b>person@example.com</b>: the email address that will sign messages.'),
    ('-CommonName', '<b>Person One</b>: the name in the certificate subject. Quote names with spaces.'),
    ('-Name', '<b>person-token</b>: the public output filename prefix; it does not name the token key.'),
    ('-Days', 'Optional validity in days; default <b>365</b>. It must fit within the CA lifetime.'),
], [112, W - 112])
add('Aliases and output names must start with a letter and use up to 48 letters, digits, underscores or hyphens. For another person, change the user alias, identity, common name and output name.', 'small')

callout('<b>For each new person:</b> use a new user alias and output name. Keep -IssuerAlias root-ca. More profiles and optional settings are listed on page 4.')

# PAGE 3
story.append(PageBreak())
title('Verify and sign email', 'The certificate is installed on the token; the files below are public copies.')

heading('5. Confirm that installation succeeded')
add('Look for this final message, then refresh or reopen your vendor token manager:')
code('Done. Certificate installed on token under alias: person')
add('<b>End Entity</b> is the correct user certificate type. It has CA:false; root-ca is its issuer.')

heading('Find the public output files')
add('With <b>-Name person-token</b>, the default folder is <b>output\\issued</b>:')
table(['File', 'What it contains'], [
    ('person-token.csr', 'The public certificate signing request.'),
    ('person-token.cer', 'The issued public certificate in DER format.'),
    ('person-token.pem', 'The same public certificate in PEM format.'),
    ('person-token-chain.pem', 'The user certificate followed by the root CA certificate.'),
], [185, W - 185])
callout('<b>The private key remains on the token.</b> The output files contain no private key, and this workflow creates no .p12 file.')

heading('Optional: validate the saved certificate')
code('java .\\TokenCheck.java verify-issued `\n  .\\output\\issued\\person-token.cer `\n  .\\output\\root-ca.pem Email "person@example.com" "Person One"')
add('Expect <b>Verified: CA-issued Email certificate</b> and the common name. This public-file check needs no token login.', 'small')

heading('6. Configure your S/MIME email application')
add('1. Use an S/MIME email application with compatible token middleware.<br/>2. Ensure it can access the certificate <b>and its token private key</b>.<br/>3. Select this signing certificate for the matching email account.<br/>4. Enable signing, send a test email, and enter the token PIN if prompted.')
add('The Email profile sets <b>digitalSignature</b> and <b>emailProtection</b>. It supports signing; email encryption and application setup are not implemented by these scripts.', 'small')
callout('<b>Recipients must trust your private root CA.</b> Verify its fingerprint through a trusted channel before adding its public certificate to an appropriate trust store. The scripts do not change trust stores.')
add('Outlook setup reference: <link href="https://support.microsoft.com/en-us/outlook/secure-messages-with-a-digital-id-in-outlook" color="#087E8B">Microsoft: Secure messages with a digital ID in Outlook</link>. Token visibility depends on your installed vendor middleware.', 'small')

# PAGE 4
story.append(PageBreak())
title('Other workflows and options', 'Use the external CSR flow only when the requester already has a key and CSR.')

heading('Sign an existing CSR with sign-csr.ps1')
code('.\\sign-csr.ps1 -RequestPath .\\request.csr `\n  -Alias root-ca -Profile Email `\n  -Identity "person@example.com" `\n  -CommonName "Person One" -Name external-person')
add('The CSR file must exist. Here <b>-Alias</b> names the CA key. The script saves <b>external-person.cer</b>, <b>external-person.pem</b> and <b>external-person-chain.pem</b> under output\\issued. Return the certificate chain to the requester for installation with the matching private key. This command does not install the user certificate on the token.', 'small')

heading('Choose a different certificate profile')
add('Change <b>-Profile</b> and supply the matching identity type in either issuance script:')
table(['Profile', 'Purpose', 'Identity'], [
    ('Email', 'S/MIME email signing', 'One email address'),
    ('Pdf', 'PDF signing; application support varies', 'One email address'),
    ('Client', 'Client authentication', 'One email address'),
    ('Server', 'TLS server signature authentication', 'One DNS name'),
], [65, 265, W - 330])
add('For Server, use an identity such as app.example.com. Wildcards, IP address SANs and multiple identities are not supported. Confirm the requested identity before issuance.', 'small')

heading('Use a different driver or token slot')
code('.\\run.ps1 -Check `\n  -ModulePath "C:\\path\\to\\vendor.dll" -SlotIndex 0')
add('Replace the example DLL path and slot index with values for your token. Pass the same <b>-ModulePath</b> and <b>-SlotIndex</b> to the creation/signing command. SlotIndex is a zero-based list position, not a slot ID.', 'small')
add('Optional settings: <b>-OutputDirectory "C:\\certificates"</b> changes the output folder. <b>-Days 180</b> changes validity. <b>-KeySize 3072</b> changes newly generated keys on run.ps1 or new-token-certificate.ps1; use a size supported by the token.', 'small')

heading('Run the software-only tests (optional)')
code('powershell -NoProfile -ExecutionPolicy Bypass -File .\\test.ps1')
add('A full JDK with javac is required. Tests create temporary software keystores, report PASS, and clean up. They do not test or modify your hardware token.', 'small')

# PAGE 5
story.append(PageBreak())
title('Fix common problems', 'Read the error first. Inspect existing token entries before retrying key creation.')

heading('Common problems')
table(['Message / symptom', 'What to do'], [
    ('Scripts are disabled', 'If permitted by your organisation, start a temporary session with <font name="Mono">powershell -NoProfile -ExecutionPolicy Bypass</font>, then run the script there. It applies to that session only.'),
    ('Driver not found / provider check failed', 'Confirm the token connection and Java/driver bitness. Supply <b>-ModulePath "C:\\path\\to\\vendor.dll"</b> and, if needed, <b>-SlotIndex 0</b> on token commands. SlotIndex is a list position, not a slot ID.'),
    ('Need to find a slot', 'Run <b>.\\run.ps1 -ListSlots</b>. This requires OpenSC pkcs11-tool. You can also inspect the vendor token manager.'),
    ('CSR not found', 'Give sign-csr.ps1 the correct -RequestPath. For a new token key, use new-token-certificate.ps1 instead.'),
    ('Output already exists', 'Choose a fresh <b>-Name</b>. This changes filenames, not the token alias.'),
    ('Alias exists / earlier attempt failed', 'Inspect the token first. Use a new alias for a new key, or explicitly reuse a complete user entry as shown below. Do not delete keys blindly.'),
    ('PIN rejected / CA lifetime too short', 'Stop and verify the PIN; scripts do not automatically retry a failed PIN. For lifetime errors, choose fewer -Days than the CA has remaining.'),
], [133, W - 133])

heading('Reuse an existing user key after inspection')
code('.\\new-token-certificate.ps1 `\n  -Alias person -IssuerAlias root-ca `\n  -Profile Email -Identity "person@example.com" `\n  -CommonName "Person One" -UseExistingKey -Name person-retry')
add('This explicitly reuses the existing key and replaces its user certificate after verification. It requires a complete private-key/certificate entry; orphan objects need inspection in the vendor tool.', 'small')

heading('Certificate exists, but the email application cannot see it')
add('Refresh the vendor token manager and confirm the user entry is present. Check that the email application supports your token middleware and can access the matching private key. Importing only a public .cer file does not make a token key accessible. The script verifies PKCS#11 storage and signing; it does not configure Windows or email clients.')
add('If recipients see an untrusted signature, check root CA trust and confirm that the sender address matches the certificate email address. Email signing setup is described on page 3.', 'small')

doc = SimpleDocTemplate(
    str(OUT), pagesize=A4, rightMargin=50, leftMargin=50,
    topMargin=72, bottomMargin=53,
    title='Moser Baer Token - Script User Guide',
    author='Script user guide', subject='Using the PowerShell token certificate scripts',
    pageCompression=1,
)
doc.build(story, onFirstPage=page, onLaterPages=page)
print(str(OUT))
