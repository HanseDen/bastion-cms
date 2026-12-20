# Themes schreiben

Diese Anleitung richtet sich an Personen, die ein Theme (Templates) für BastionCMS schreiben.
Sie beschreibt den Stand nach Phase 0. Was noch fehlt, steht am Ende unter „Geplant“.

BastionCMS geht davon aus, dass ein Fehler im Theme keine Sicherheitslücke werden darf. Deshalb
prüft es jedes Template beim Start, bevor es übersetzt wird. Ein Theme, das eine Regel verletzt,
wird **ganz abgelehnt**: Gatehouse startet dann nicht und meldet sich nie bereit. Es gibt keine
Seite, die mit einem halb geladenen Theme ausgeliefert wird.

## Aufbau eines Themes

- Ein Theme ist ein Verzeichnis mit Templates, im Image unter dem Pfad aus `theme_dir`.
  Unterverzeichnisse sind bis zur Tiefe 4 erlaubt.
- Namen bestehen aus Kleinbuchstaben, Ziffern, `-` und `_`, getrennt durch `/`, und enden
  zwingend auf `.html`, höchstens 128 Zeichen (`page.html`, `partials/menu.html`).
- **Jede Datei im Theme-Verzeichnis ist ein Template.** Eine andere Datei (`README.md`,
  `style.css`, `.gitkeep`) wird nicht übersprungen, sondern lässt das ganze Theme scheitern
  (`InvalidName`).
- Symbolische Links und alles außer normalen Dateien und Verzeichnissen werden abgelehnt.
- Grenzen je Theme: höchstens 256 Templates und 256 KiB je Template. Je Seite gibt es ein
  Budget an Rechenschritten, eine Grenze für die Verschachtelungstiefe (gegen endlose
  Includes) und höchstens 2 MiB Ausgabe. Wer eine Grenze überschreitet, bekommt einen Fehler,
  keine abgeschnittene Seite.
- Gatehouse rendert jede Seite mit `page.html`. Beim Start probiert es das Template mit genau
  den Werten aus, die eine Seite bekommt, einmal mit Teaser und einmal ohne. Verwendet das
  Template einen Wert, den es nicht gibt, startet Gatehouse nicht.

### Werte in `page.html`

| Wert | Inhalt |
|---|---|
| `title` | Titel der Seite (Text) |
| `teaser` | Teaser (Text), nur vorhanden, wenn die Seite einen hat |
| `has_teaser` | `true`, wenn es einen Teaser gibt |

`teaser` darf deshalb nur innerhalb von `{% if has_teaser %}` stehen.

Beispiel (das Demo-Theme, `deploy/theme/page.html`):

```html
<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<title>{{ title }}</title>
</head>
<body>
<main>
<h1>{{ title }}</h1>
{% if has_teaser %}<p>{{ teaser }}</p>{% endif %}
</main>
</body>
</html>
```

## Template-Sprache

Die Syntax ist die von Jinja (vertraut aus Twig), aber stark eingeschränkt.

**Erlaubt:**

- `{{ wert }}`: Ausgabe eines Werts. Die Ausgabe wird immer HTML-kodiert; das lässt sich
  nicht abschalten.
- `{% if %}`, `{% elif %}`, `{% else %}`, `{% endif %}` mit Vergleichen und `and`, `or`,
  `not`.
- `{% for eintrag in liste %}` … `{% endfor %}`.
- `{% include "partials/menu.html" %}`: fügt ein anderes Template desselben Themes ein. Der
  Name muss als fester Text dastehen, nicht als Wert.
- `{% extends "layout.html" %}` mit `{% block name %}` … `{% endblock %}`: Vererbung von
  Layouts wie in Twig.
- `{# Kommentar #}`, aber nur im Text zwischen Tags.

So lassen sich zum Beispiel Kopf, Fuß und Menü in eigene Templates auslagern:

```html
{# layout.html #}
<!DOCTYPE html>
<html lang="de">
<head><meta charset="utf-8"><title>{{ title }}</title></head>
<body>
<header>{% include "partials/menu.html" %}</header>
<main>{% block content %}{% endblock %}</main>
</body>
</html>
```

```html
{# page.html #}
{% extends "layout.html" %}
{% block content %}<h1>{{ title }}</h1>{% endblock %}
```

**Nicht erlaubt** (Ablehnung beim Start):

- Filter (`|upper`, `|safe`, `|raw` und alle anderen), Makros, `set`, `import`, `from`,
  `call`, `filter`, `autoescape`. Damit gibt es keinen Weg, die Kodierung abzuschalten.
- Operatoren, die Text bauen oder rechnen (`~`, `+`, `*` …). Ein Template liest Werte,
  vergleicht sie und verknüpft Bedingungen, mehr nicht.
- `include` und `extends` mit einem berechneten Namen. Dateien außerhalb des Themes sind nicht
  erreichbar.
- Template-Tags (`{% … %}`, also auch `if`, `for`, `include`, `block`) innerhalb eines
  HTML-Tags oder Attributs; sie dürfen nur im Text stehen.

## Regeln für HTML

### Elemente

Nur eine feste Liste von Elementen ist erlaubt: die üblichen Struktur-, Text-, Listen-,
Tabellen-, Bild- und Formularelemente. Abgelehnt werden insbesondere `<script>`, `<style>`,
`<iframe>`, `<object>`, `<embed>`, `<svg>` und `<math>`. Die vollständige Liste steht in
`crates/bastioncms-render/src/template.rs` (`ALLOWED_ELEMENTS`).

### Attribute

- **Keine Event-Handler.** Kein Attribut, das mit `on` beginnt (`onclick`, `onload` …), und
  weder `srcdoc` noch `http-equiv`.
- **Werte in Attributen nur an harmlosen Stellen.** Ein `{{ wert }}` darf nur in einem
  Attributwert in Anführungszeichen stehen, und nur bei `class`, `title`, `alt`, `lang`,
  `width`, `height`, `placeholder`, `aria-label` und allen `data-*`-Attributen. Nie innerhalb eines Tags (als
  Attributname), in einem Wert ohne Anführungszeichen, in `style` oder in einem Event-Handler.
- **Keine Werte in URL-Attributen.** In `href`, `src`, `srcset`, `action`, `formaction`,
  `poster`, `data`, `cite`, `background`, `xlink:href`, `ping` und `manifest` darf kein
  `{{ wert }}` stehen, auch kein `javascript:`, `vbscript:` oder `data:` und überhaupt kein
  `&` (also auch kein `?a=1&b=2`). Feste Links wie `<a href="/impressum">` sind erlaubt.
- Ein Script-Schema (`javascript:`, `vbscript:`) ist in keinem Attributwert erlaubt.

### Zeichenreferenzen in Attributwerten (wichtig)

In Attributwerten außerhalb von URLs sind **nur diese sechs Zeichenreferenzen** erlaubt:

| Referenz | Zeichen |
|---|---|
| `&amp;` | `&` |
| `&lt;` | `<` |
| `&gt;` | `>` |
| `&quot;` | `"` |
| `&#x27;` | `'` |
| `&#x2f;` | `/` |

Alle anderen werden abgelehnt, auch harmlos aussehende wie `&nbsp;`, `&auml;`, `&#228;`,
`&euro;` oder `&copy;`. Gatehouse startet dann nicht und schreibt ins Log:

```
ERROR theme refused refused=CharacterReference
```

**Abhilfe:** Das Zeichen selbst schreiben. Templates sind UTF-8, daher geht
`title="Größe in €"` ohne Weiteres. Für ein geschütztes Leerzeichen das Zeichen U+00A0 selbst
eintragen (im Editor meist über eine Tastenkombination oder Kopieren). Wer es im Quelltext
sichtbar haben will, kann ein Leerzeichen und CSS (`white-space: nowrap`) verwenden.

**Warum:** Der Browser löst Zeichenreferenzen in jedem Attributwert auf, bevor er den Wert
verwendet. Aus `&#106;avascript&colon;` wird so `javascript:`. Die Prüfung beim Start könnte
das nur erkennen, wenn sie jede der über 2.000 benannten Referenzen von HTML genau so auflöst
wie der Browser. Stattdessen sind nur die sechs Referenzen erlaubt, die die Kodierung selbst
schreibt; keine davon kann ein Schema bilden. Im Text zwischen Tags gilt die Regel nicht, dort
sind alle Referenzen erlaubt.

### Ausgabe von Werten im Text

`{{ wert }}` im Text wird HTML-kodiert (`&`, `<`, `>`, `"`, `'`, `/`). Innerhalb von `<title>`
und `<textarea>` sind Werte erlaubt, Markup und Template-Tags nicht.

## JavaScript

Inline-JavaScript ist in Themes nicht möglich: kein `<script>`, keine Event-Handler wie
`onclick`, keine `javascript:`-Links. Die Auslieferung sendet eine Content Security Policy, die
Inline-Skripte ohnehin blockiert (ADR 0004).

Geplant ist JavaScript als **Theme-Asset**: eine eigene Datei im Theme, eingebunden mit
Prüfsumme (Subresource Integrity), die auch in der Content Security Policy steht. Statt
`onclick` registriert das Skript seine Handler selbst:

```js
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-action=menu]");
  if (button) {
    document.querySelector("nav").toggleAttribute("hidden");
  }
});
```

Mit `data-*`-Attributen und einem Handler am Dokument (Event Delegation) funktioniert das auch
für Elemente, die später eingefügt werden.

**Achtung bei `data-*`:** Diese Attribute dürfen Werte aus Inhalten enthalten (z. B.
`data-id="{{ title }}"`). Die Kodierung schützt nur das HTML, nicht das, was ein Skript daraus
macht. Eigene Skripte dürfen solche Werte nie als URL, HTML oder Code verwenden (kein
`innerHTML`, kein `location = …`), und Bibliotheken, die `data-*` als Verhalten auswerten (etwa
`data-hx-*`), dürfen keine Werte aus Inhalten bekommen. Für Skripte, die DOM-Inhalte setzen, ist Trusted
Types empfohlen.

## Fehlersuche

Lehnt Gatehouse ein Theme ab, steht im Log die verletzte Regel, nie der Inhalt des Templates:

| Meldung (`refused=…`) | Bedeutung |
|---|---|
| `InvalidName` | Dateiname außerhalb von `[a-z0-9_-]`, Segmenten mit `/` und Endung |
| `TooLarge`, `TooMany` | Template zu groß oder zu viele Templates |
| `Duplicate` | zwei Templates mit demselben Namen |
| `Unclosed` | `{{`, `{%` oder `{#` nicht geschlossen |
| `ForbiddenExpression` | Filter, Operator oder anderer nicht erlaubter Ausdruck |
| `ForbiddenTag` | nicht erlaubtes Tag, oder `include`/`extends` ohne festen Namen |
| `ForbiddenElement` | `<script>`, `<style>`, eingebettetes Dokument oder anderes nicht erlaubtes Element |
| `ForbiddenAttribute` | Event-Handler (`on…`), `srcdoc` oder `http-equiv` |
| `ScriptUrl` | Script-URL oder Zeichenreferenz in einem URL-Attribut |
| `CharacterReference` | Zeichenreferenz außer den sechs erlaubten in einem Attributwert |
| `UnsafePosition` | Wert oder Template-Konstrukt an einer Stelle, an der Kodierung nicht schützt |
| `Syntax` | die Template-Engine versteht die Syntax nicht |
| `Io` | Datei nicht lesbar, Link oder keine normale Datei |
| `UnknownTemplate` (bei „page template does not render“) | es gibt kein `page.html` |
| `Failed` (ebenso) | `page.html` braucht einen Wert, den Seiten nicht haben |
| `Limit`, `OutputTooLarge` (ebenso) | Rechenschritte, Tiefe oder Ausgabegröße überschritten |

## Geplant (Phase 1)

- **Links aus Werten**, etwa für Menüs: eine eigene, geprüfte Link-Funktion, die nur sichere
  Ziele erzeugt. Bis dahin sind Links im Theme fest.
- **Theme-Assets** (CSS, JavaScript, Bilder) mit Prüfsumme und Eintrag in der Content
  Security Policy.
