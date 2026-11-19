// Shared standard report typography and page furniture.
#let navy = rgb("#163B63")
#let blue = rgb("#2F72B7")
#let sky = rgb("#5C9BD1")
#let ink = rgb("#24364A")
#let muted = rgb("#607387")
#let border = rgb("#B9C8D6")
#let surface = rgb("#E9EEF3")
#let surface-2 = rgb("#F0F3F6")
#let pale-blue = rgb("#EDF3F8")
#let green = rgb("#398260")
#let pale-green = rgb("#E4F0E9")
#let amber = rgb("#B98220")
#let pale-amber = rgb("#F4EAD3")
#let red = rgb("#B84545")
#let pale-red = rgb("#F8EDED")
#let white = rgb("#FFFFFF")
#let grade-colors = (P1: red, P2: amber, P3: blue)
#let report-fonts = ("Microsoft YaHei", "SimSun", "Segoe UI Symbol")

// Keep the text intact. For an unbreakable token wider than the cell,
// place a native line break between measured pieces.
#let long-token = regex("[!-~]{12,}")
#let fitting-text(value) = {
  if type(value) != str { return value }
  let lines = value.split("\n")
  if not value.contains(long-token) { return lines.map(line => [#line]).join(linebreak()) }
  layout(size => {
    for (index, line) in lines.enumerate() {
      if index > 0 { linebreak() }
      let offset = 0
      for match in line.matches(long-token) {
        line.slice(offset, match.start)
        let token = match.text
        if measure(token).width <= size.width or measure(token, width: size.width).width < size.width {
          token
        } else {
          while token != "" {
            let low = 1
            let high = token.len()
            while low < high {
              let mid = calc.floor((low + high + 1) / 2)
              if measure(token.slice(0, mid)).width <= size.width - 1pt { low = mid } else { high = mid - 1 }
            }
            token.slice(0, low)
            token = token.slice(low)
            if token != "" { linebreak() }
          }
        }
        offset = match.end
      }
      line.slice(offset)
    }
  })
}

#let report-page(header: none, footer: none, landscape: true, fonts: report-fonts,
  leading: 0.95em, spacing: 8pt, ink-color: ink, body) = {
  set page(paper: "a4", flipped: landscape, fill: white,
    margin: (left: 10mm, right: 10mm, top: 21mm, bottom: 16mm), header: header, footer: footer)
  set text(font: fonts, size: 11pt, fill: ink-color)
  set par(leading: leading, spacing: spacing)
  body
}

#let report-layout(title: "", date: "", landscape: true, body) = {
  set document(title: title, author: "VStackLens")
  show: report-page.with(landscape: landscape,
    header: [#grid(columns: (1fr, auto), gutter: 8pt,
      text(size: 10pt, fill: navy, weight: "semibold")[#title],
      text(size: 10pt, fill: muted)[#date])
      #v(2pt)#line(length: 100%, stroke: 0.6pt + border)],
    footer: context [#line(length: 100%, stroke: 0.5pt + border)#v(2pt)
      #grid(columns: (1fr, auto), gutter: 8pt, text(size: 10pt, fill: muted)[#title],
        text(size: 10pt, fill: muted)[第 #counter(page).display() / #counter(page).final().first() 页])],
  )
  show heading: set block(above: 5mm, below: 3mm)
  show heading.where(level: 1): set text(size: 16pt, fill: navy, weight: "bold")
  show heading.where(level: 2): set text(size: 13pt, fill: navy, weight: "bold")
  body
}

#let badge(level) = box(inset: (x: 5pt, y: 2pt), radius: 2pt,
  stroke: 0.6pt + grade-colors.at(level, default: muted),
  text(weight: "bold", fill: grade-colors.at(level, default: muted))[#level])

#let report-table(headers, rows, columns: (1fr, 1fr), row-padding: 5pt, above: 3mm) = {
  set text(size: 10.5pt)
  block(above: above, table(columns: columns, inset: (x: 5pt, y: row-padding), stroke: 0.45pt + border,
    table.header(repeat: true, ..headers.map(value => table.cell(fill: navy, text(fill: white, weight: "bold")[#value]))),
    ..rows.flatten().map(value => [#fitting-text(value)]),
  ))
}

// Short findings stay together. A genuinely long item flows as a table whose
// repeating header retains the finding name; text is never shrunk to fit.
#let report-item(title, content, rows, keep-height: 173mm) = context {
  if measure(content, width: 277mm).height <= keep-height {
    block(above: 6mm, breakable: false)[#content]
  } else {
    report-table(("内容", title), rows, columns: (1fr, 5fr), above: 6mm)
  }
}
