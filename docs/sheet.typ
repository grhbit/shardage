// mise run sheet
// Or:
//   typst compile --ignore-system-fonts docs/sheet.typ docs/sheet.pdf
//   typst compile --ignore-system-fonts --input compact=true docs/sheet.typ docs/sheet-compact.pdf
#let compact = sys.inputs.at("compact", default: "false") == "true"

#set document(
  title: if compact {
    "shardage | SLIP-39 compact recovery sheets"
  } else {
    "shardage | SLIP-39 recovery sheets"
  },
  date: none,
)
#set page(paper: "a4", fill: white, margin: 0pt)
#set text(font: "DejaVu Sans Mono", size: 8pt, fill: luma(30))
#let rule = 0.55pt + luma(108)
#let guide = 0.4pt + luma(175)
#let underline-field = move(dy: 1.3mm, line(length: 100%, stroke: guide))
#let label(body) = text(size: 7pt, weight: "bold", tracking: 0.5pt, body)
#let date-sep = text(size: 7pt, fill: luma(160))[-]
#let date-field = grid(
  columns: (2fr, auto, 1fr, auto, 1fr),
  column-gutter: 1mm,
  align: bottom,
  underline-field, date-sep, underline-field, date-sep, underline-field,
)

#let box-count = if compact { 4 } else { 8 }
#let box-width = if compact { 5.5mm } else { 6.5mm }
#let num-width = if compact { 5mm } else { 6mm }
#let col-width = num-width + box-width * box-count
#let col-gutter = if compact { 4mm } else { 8mm }
#let card-width = if compact { 105mm } else { 210mm }
#let card-x-inset = if compact { 8mm } else { 10mm }
#let field-width = if compact { 11mm } else { 20mm }

#let row(number) = grid(
  columns: (num-width, box-width * box-count), align: left + horizon,
  text(size: 8pt, weight: "bold", if number < 10 { "0" + str(number) } else { str(number) }),
  grid(
    columns: (box-width,) * box-count,
    ..range(box-count).map(i => rect(
      width: box-width, height: 7mm,
      stroke: (
        left: if i == 0 or (not compact and i == 4) { rule } else { guide },
        right: if i == box-count - 1 { rule },
        top: rule,
        bottom: rule,
      ),
    )),
  ),
)

#let card() = block(width: card-width, height: 148.5mm, inset: (x: card-x-inset, y: 8mm))[
  #grid(columns: (1fr, auto), align: horizon,
    text(font: "Libertinus Serif", weight: "bold", size: 20pt)[shardage],
    if compact { label[SLIP-39 / COMPACT SHEET] } else { label[SLIP-39 / RECOVERY SHEET] })
  #v(1mm)
  #line(length: 100%, stroke: 1pt)
  #v(2mm)
  #if compact {
    grid(columns: (auto, 1fr, auto, field-width, auto, field-width), column-gutter: (2mm, 4mm, 2mm, 4mm, 2mm), align: bottom,
      label[LABEL], underline-field,
      label[SHEET NO.], underline-field,
      label[THRESHOLD], underline-field)
  } else {
    grid(columns: (auto, 55mm, 1fr, auto, field-width, auto, field-width), column-gutter: (2mm, 2mm, 2mm, 2mm, 4mm, 2mm), align: bottom,
      label[LABEL], underline-field, [],
      label[SHEET NO.], underline-field,
      label[THRESHOLD], underline-field)
  }
  #v(3mm)
  #text(font: "Libertinus Serif", size: 10pt)[
    #if compact [Write the *first four letters* of each word, column by column.] else [Write each *full word* (up to 8 letters), column by column.]
  ]
  #v(2mm)
  #grid(columns: (col-width,) * 3, column-gutter: col-gutter,
    ..range(3).map(col => grid(columns: 1, row-gutter: 1.2mm,
      ..range(11).map(i => row(11 * col + i + 1)))))
  #v(3mm)
  #if compact {
    grid(columns: (auto, 1fr, auto), align: bottom, column-gutter: (2mm, 4mm),
      label[DATE VERIFIED], date-field, label[STORE SEPARATELY])
  } else {
    grid(columns: (auto, 42mm, 1fr, auto), align: bottom, column-gutter: 2mm,
      label[DATE VERIFIED], date-field, [], label[STORE SEPARATELY])
  }
]

#if compact {
  place(top + left, dx: 105mm, line(angle: 90deg, length: 297mm, stroke: (paint: luma(155), thickness: 0.45pt, dash: "dashed")))
}
#place(top + left, dy: 148.5mm, line(length: 210mm, stroke: (paint: luma(155), thickness: 0.45pt, dash: "dashed")))
#if compact {
  grid(columns: (105mm, 105mm), ..range(4).map(_ => card()))
} else {
  grid(columns: (210mm,), ..range(2).map(_ => card()))
}
