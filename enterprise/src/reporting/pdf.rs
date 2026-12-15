use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};

use crate::AuditReport;

use super::{summary, TITLE};

const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
const ROWS_PER_PAGE: usize = 32;
const FONT: Name<'static> = Name(b"F1");
const BOLD: Name<'static> = Name(b"F2");

enum Row {
    Metric(&'static str, String),
    Heading(&'static str),
    Text(String),
}

pub(super) fn render(report: &AuditReport) -> Vec<u8> {
    let mut rows: Vec<_> = summary(report)
        .into_iter()
        .map(|(name, value)| Row::Metric(name, value))
        .collect();
    for (heading, items) in [
        ("Patterns", &report.patterns),
        ("Recommendations", &report.recommendations),
    ] {
        rows.push(Row::Heading(heading));
        if items.is_empty() {
            rows.push(Row::Text("None.".to_owned()));
        }
        for item in items {
            let mut line = String::from("- ");
            for word in item.split_whitespace() {
                if line.len() + word.len() > 74 {
                    rows.push(Row::Text(line.trim_end().to_owned()));
                    line = String::from("  ");
                }
                line.push_str(word);
                line.push(' ');
            }
            rows.push(Row::Text(line.trim_end().to_owned()));
        }
    }

    let catalog = Ref::new(1);
    let pages = Ref::new(2);
    let regular_font = Ref::new(3);
    let bold_font = Ref::new(4);
    let mut pdf = Pdf::new();
    let page_count = rows.len().div_ceil(ROWS_PER_PAGE);
    let page_ids: Vec<_> = (0..page_count)
        .map(|index| Ref::new(5 + 2 * index as i32))
        .collect();

    pdf.catalog(catalog).pages(pages);
    pdf.pages(pages)
        .kids(page_ids.iter().copied())
        .count(page_count as i32);
    pdf.type1_font(regular_font).base_font(Name(b"Helvetica"));
    pdf.type1_font(bold_font).base_font(Name(b"Helvetica-Bold"));

    for (index, (page, rows)) in page_ids
        .into_iter()
        .zip(rows.chunks(ROWS_PER_PAGE))
        .enumerate()
    {
        let stream = Ref::new(6 + 2 * index as i32);
        let mut page_writer = pdf.page(page);
        page_writer
            .parent(pages)
            .media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT))
            .contents(stream);
        page_writer
            .resources()
            .fonts()
            .pair(FONT, regular_font)
            .pair(BOLD, bold_font);
        page_writer.finish();

        let mut content = Content::new();
        content
            .set_fill_rgb(0.07, 0.17, 0.22)
            .rect(0.0, 751.0, PAGE_WIDTH, 91.0)
            .fill_nonzero();
        content
            .set_fill_rgb(0.09, 0.49, 0.47)
            .rect(0.0, 751.0, 8.0, 91.0)
            .fill_nonzero();
        content.set_fill_rgb(1.0, 1.0, 1.0);
        text(&mut content, BOLD, 25.0, 48.0, 787.0, TITLE);
        if index == 0 {
            content
                .set_fill_rgb(0.92, 0.96, 0.96)
                .rect(47.0, 584.0, 501.0, 146.0)
                .fill_nonzero();
        }
        content.set_fill_rgb(0.10, 0.18, 0.23);
        let mut y = 711.0;
        for row in rows {
            match row {
                Row::Metric(name, value) => {
                    text(&mut content, BOLD, 11.0, 61.0, y, name);
                    text(&mut content, FONT, 11.0, 240.0, y, value);
                }
                Row::Heading(name) => {
                    y -= 13.0;
                    text(&mut content, BOLD, 14.0, 48.0, y, name);
                }
                Row::Text(value) => text(&mut content, FONT, 11.0, 55.0, y, value),
            }
            y -= 19.0;
        }

        content.set_fill_rgb(0.30, 0.38, 0.43);
        text(
            &mut content,
            FONT,
            9.0,
            48.0,
            43.0,
            "Password Strength Checker",
        );
        text(
            &mut content,
            FONT,
            9.0,
            467.0,
            43.0,
            &format!("Page {} of {page_count}", index + 1),
        );
        pdf.stream(stream, &content.finish());
    }
    pdf.finish()
}

fn text(content: &mut Content, font: Name<'_>, size: f32, x: f32, y: f32, value: &str) {
    content
        .begin_text()
        .set_font(font, size)
        .set_text_matrix([1.0, 0.0, 0.0, 1.0, x, y])
        .show(Str(value.as_bytes()))
        .end_text();
}
