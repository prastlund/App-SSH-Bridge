# SSH-brygga 0.1 (prototyp)

## Installera
1. Inställningar → Appar → Installera app → ⋮ → Repositories. Lägg till adressen till detta GitHub-repo.
2. Installera **SSH-brygga** och starta.
3. Öppna gränssnittet.

Ny version: höj `version` i `ssh_brygga/config.yaml`, så erbjuder HA en uppdatering.

## Kom igång
1. Lägg till en enhet och lägg in bryggans publika nyckel i enhetens `authorized_keys`.
2. Hämta värdnyckeln, jämför fingeravtrycket och godkänn.
3. Lägg till en klient och spara token (visas bara en gång).
4. Välj nivå per enhet.

## Nivåer
- **ingen**: enheten syns inte för klienten.
- **läsa**: endast kommandona under "Läsa".
- **styra**: även kommandona under "Styra".
- **full**: valfritt kommando.

Kommandona är fasta strängar utan argument från AI:n. "Läsa" är bara så säkert som det du själv lägger dit.

## Anslut
- Med header: `http://<ha-ip>:8722/mcp` och `Authorization: Bearer <token>`
- Utan header: `http://<ha-ip>:8722/c/<token>/mcp`

## Begränsningar
- Ingen OAuth och ingen TLS. Använd bara på LAN tills HTTPS finns framför. Öppna inte porten i routern.
- Ingen godkännandeknapp per kommando.
- Windows, UniFi, webOS och iPad är inte testade.
- Ge aldrig en klient nivån full på Home Assistant-värden eller en enhet som kan ändra bryggans data.
