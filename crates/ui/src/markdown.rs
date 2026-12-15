//! Small GPUI Markdown renderer for AI replies.
//!
//! It intentionally renders into normal layout flow (no webview), covering the
//! constructs that show up in chat answers: headings, paragraphs, lists,
//! quotes, rules, fenced code and inline emphasis/code/links.

use std::cell::Cell;
use std::rc::Rc;

use gpui_kit::component::Theme;
use gpui_kit::prelude::*;
use gpui_kit::{
    div, px, AnyElement, App, Div, Entity, Font, FontStyle, FontWeight, Rgba, StyledText,
    StrikethroughStyle, TextRun, UnderlineStyle,
};

use crate::selectable_text::SelectableText;
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};

#[derive(Clone, Copy, Default)]
struct Style {
    bold: usize,
    italic: usize,
    strike: usize,
    code: bool,
    link: bool,
}

enum Block {
    Text {
        text: String,
        runs: Vec<TextRun>,
        size: f32,
        quote: bool,
    },
    Code {
        lang: String,
        text: String,
    },
    Rule,
}

fn text_font(theme: &Theme, code: bool) -> Font {
    Font {
        family: if code {
            theme.mono_font_family.clone()
        } else {
            theme.font_family.clone()
        },
        features: Default::default(),
        fallbacks: None,
        weight: FontWeight::NORMAL,
        style: FontStyle::Normal,
    }
}

fn push_run(
    inline: &mut String,
    runs: &mut Vec<TextRun>,
    text: &str,
    style: Style,
    heading: bool,
    theme: &Theme,
) {
    if text.is_empty() {
        return;
    }
    inline.push_str(text);
    let mut font = text_font(theme, style.code);
    if heading || style.bold > 0 {
        font.weight = FontWeight::BOLD;
    }
    if style.italic > 0 {
        font.style = FontStyle::Italic;
    }
    let color = if style.code || style.link {
        theme.colors.accent
    } else {
        theme.colors.foreground
    };
    runs.push(TextRun {
        len: text.len(),
        font,
        color,
        background_color: style.code.then(|| theme.colors.accent.opacity(0.14)),
        underline: style.link.then(|| UnderlineStyle {
            thickness: px(1.),
            color: Some(theme.colors.accent),
            wavy: false,
        }),
        strikethrough: (style.strike > 0).then(|| StrikethroughStyle {
            thickness: px(1.),
            color: Some(theme.colors.muted_foreground),
        }),
    });
}

fn flush_text(
    blocks: &mut Vec<Block>,
    inline: &mut String,
    runs: &mut Vec<TextRun>,
    heading: Option<u8>,
    quote: usize,
    theme: &Theme,
) {
    let text = std::mem::take(inline);
    let mut runs = std::mem::take(runs);
    if text.trim().is_empty() {
        return;
    }
    if runs.is_empty() {
        runs.push(TextRun {
            len: text.len(),
            font: text_font(theme, false),
            color: theme.colors.foreground,
            background_color: None,
            underline: None,
            strikethrough: None,
        });
    }
    let size = match heading {
        Some(1) => 18.0,
        Some(2) => 16.0,
        Some(3) => 14.0,
        Some(4) => 12.5,
        _ => 12.0,
    };
    blocks.push(Block::Text {
        text,
        runs,
        size,
        quote: quote > 0,
    });
}

fn parse(source: &str, theme: &Theme) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut inline = String::new();
    let mut runs = Vec::new();
    let mut style = Style::default();
    let mut heading: Option<u8> = None;
    let mut quote = 0usize;
    let mut list_stack: Vec<(bool, u64)> = Vec::new();
    let mut pending_prefix: Option<String> = None;
    let mut code: Option<(String, String)> = None;

    let mut parser = Parser::new_ext(
        source,
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS,
    );
    while let Some(event) = parser.next() {
        if let Some((_, body)) = code.as_mut() {
            match event {
                Event::Text(text) => body.push_str(&text),
                Event::End(TagEnd::CodeBlock) => {
                    let (lang, text) = code.take().expect("code block");
                    blocks.push(Block::Code { lang, text });
                }
                _ => {}
            }
            continue;
        }

        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some(match level {
                    HeadingLevel::H1 => 1,
                    HeadingLevel::H2 => 2,
                    HeadingLevel::H3 => 3,
                    HeadingLevel::H4 => 4,
                    _ => 5,
                });
                inline.clear();
                runs.clear();
            }
            Event::End(TagEnd::Heading(_)) => {
                flush_text(&mut blocks, &mut inline, &mut runs, heading, quote, theme);
                heading = None;
            }
            Event::Start(Tag::Paragraph) => {}
            Event::End(TagEnd::Paragraph) => {
                if list_stack.is_empty() {
                    flush_text(&mut blocks, &mut inline, &mut runs, heading, quote, theme);
                }
            }
            Event::Start(Tag::BlockQuote(_)) => quote += 1,
            Event::End(TagEnd::BlockQuote(_)) => quote = quote.saturating_sub(1),
            Event::Start(Tag::List(start)) => {
                list_stack.push((start.is_some(), start.unwrap_or(1)));
            }
            Event::End(TagEnd::List(_)) => {
                list_stack.pop();
                if list_stack.is_empty() {
                    flush_text(&mut blocks, &mut inline, &mut runs, heading, quote, theme);
                }
            }
            Event::Start(Tag::Item) => {
                let depth = list_stack.len().saturating_sub(1);
                let marker = match list_stack.last_mut() {
                    Some((true, next)) => {
                        let value = *next;
                        *next += 1;
                        format!("{value}. ")
                    }
                    _ => "• ".to_string(),
                };
                pending_prefix = Some(format!("{}{}", "  ".repeat(depth), marker));
            }
            Event::End(TagEnd::Item) => {
                if !inline.ends_with('\n') {
                    inline.push('\n');
                    runs.push(TextRun {
                        len: 1,
                        font: text_font(theme, false),
                        color: theme.colors.foreground,
                        background_color: None,
                        underline: None,
                        strikethrough: None,
                    });
                }
                flush_text(&mut blocks, &mut inline, &mut runs, heading, quote, theme);
                pending_prefix = None;
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                let lang = match kind {
                    CodeBlockKind::Fenced(lang) => lang.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
                code = Some((lang, String::new()));
            }
            Event::Start(Tag::Strong) => style.bold += 1,
            Event::End(TagEnd::Strong) => style.bold = style.bold.saturating_sub(1),
            Event::Start(Tag::Emphasis) => style.italic += 1,
            Event::End(TagEnd::Emphasis) => style.italic = style.italic.saturating_sub(1),
            Event::Start(Tag::Strikethrough) => style.strike += 1,
            Event::End(TagEnd::Strikethrough) => style.strike = style.strike.saturating_sub(1),
            Event::Start(Tag::Link { .. }) => style.link = true,
            Event::End(TagEnd::Link) => style.link = false,
            Event::Start(Tag::Image { .. }) => style.link = true,
            Event::End(TagEnd::Image) => style.link = false,
            Event::Text(text) => {
                if let Some(prefix) = pending_prefix.take() {
                    push_run(&mut inline, &mut runs, &prefix, style, heading.is_some(), theme);
                }
                push_run(
                    &mut inline,
                    &mut runs,
                    &text,
                    style,
                    heading.is_some(),
                    theme,
                );
            }
            Event::Code(text) => {
                if let Some(prefix) = pending_prefix.take() {
                    push_run(&mut inline, &mut runs, &prefix, style, heading.is_some(), theme);
                }
                let mut code_style = style;
                code_style.code = true;
                push_run(
                    &mut inline,
                    &mut runs,
                    &text,
                    code_style,
                    heading.is_some(),
                    theme,
                );
            }
            Event::SoftBreak => push_run(
                &mut inline,
                &mut runs,
                " ",
                style,
                heading.is_some(),
                theme,
            ),
            Event::HardBreak => push_run(
                &mut inline,
                &mut runs,
                "\n",
                style,
                heading.is_some(),
                theme,
            ),
            Event::Rule => {
                flush_text(&mut blocks, &mut inline, &mut runs, heading, quote, theme);
                blocks.push(Block::Rule);
            }
            Event::TaskListMarker(checked) => push_run(
                &mut inline,
                &mut runs,
                if checked { "[x] " } else { "[ ] " },
                style,
                heading.is_some(),
                theme,
            ),
            Event::Html(text) | Event::InlineHtml(text) => push_run(
                &mut inline,
                &mut runs,
                &text,
                style,
                heading.is_some(),
                theme,
            ),
            _ => {}
        }
    }

    if let Some((_, text)) = code.take() {
        blocks.push(Block::Code {
            lang: String::new(),
            text,
        });
    }
    flush_text(&mut blocks, &mut inline, &mut runs, heading, quote, theme);
    blocks
}

/// Render an AI response as Markdown in the right-hand assistant panel.
pub fn render_markdown(source: &str, theme: &Theme) -> AnyElement {
    let mut column = div().flex().flex_col().gap_2().w_full().min_w(px(0.));
    for block in parse(source, theme) {
        match block {
            Block::Text {
                text,
                runs,
                size,
                quote,
            } => {
                let mut el = div()
                    .w_full()
                    .min_w(px(0.))
                    .text_size(px(size))
                    .child(StyledText::new(text).with_runs(runs));
                if quote {
                    el = el
                        .pl_2()
                        .py_1()
                        .border_l_2()
                        .border_color(theme.colors.accent)
                        .bg(theme.colors.accent.opacity(0.07));
                }
                column = column.child(el);
            }
            Block::Code { lang, text } => {
                let mut card = div()
                    .w_full()
                    .min_w(px(0.))
                    .rounded(px(6.))
                    .bg(theme.colors.list)
                    .border_1()
                    .border_color(theme.colors.border)
                    .p_2()
                    .flex()
                    .flex_col()
                    .gap_1();
                if !lang.trim().is_empty() {
                    card = card.child(
                        div()
                            .text_size(px(9.))
                            .text_color(theme.colors.muted_foreground)
                            .child(lang.to_uppercase()),
                    );
                }
                card = card.child(
                    div()
                        .w_full()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .font_family(theme.mono_font_family.clone())
                        .text_size(px(10.5))
                        .child(text.trim_end().to_string()),
                );
                column = column.child(card);
            }
            Block::Rule => {
                column = column.child(
                    div()
                        .w_full()
                        .h(px(1.))
                        .my_2()
                        .bg(theme.colors.border),
                );
            }
        }
    }
    column.into_any_element()
}

/// One rendered Markdown reply whose blocks are selectable text views.
pub struct MarkdownView {
    source: String,
    id_base: usize,
    base_size: f32,
    owner: Rc<Cell<Option<usize>>>,
    blocks: Vec<Block>,
    entities: Vec<Option<Entity<SelectableText>>>,
    colors: Option<(Rgba, Rgba, Rgba)>,
}

impl MarkdownView {
    pub fn new(id_base: usize, owner: Rc<Cell<Option<usize>>>, base_size: f32) -> Self {
        Self {
            source: String::new(),
            id_base,
            base_size,
            owner,
            blocks: Vec::new(),
            entities: Vec::new(),
            colors: None,
        }
    }

    pub fn set_content(
        &mut self,
        source: String,
        theme: &Theme,
        base_size: f32,
        cx: &mut App,
    ) {
        let colors = (
            theme.colors.foreground.to_rgb(),
            theme.colors.accent.to_rgb(),
            theme.colors.muted_foreground.to_rgb(),
        );
        let same = self.source == source
            && (self.base_size - base_size).abs() < 0.01
            && self.colors == Some(colors);
        if same {
            return;
        }
        self.source = source;
        self.base_size = base_size;
        self.colors = Some(colors);
        self.blocks = parse(&self.source, theme);
        self.entities.clear();
        let owner = self.owner.clone();
        for (index, block) in self.blocks.iter().enumerate() {
            let id = self.id_base + index;
            match block {
                Block::Text { text, runs, size, .. } => {
                    let text = text.clone();
                    let runs = runs.clone();
                    let size = *size;
                    let entity = cx.new(|cx| {
                        let mut view = SelectableText::new(
                            id,
                            owner.clone(),
                            text,
                            colors.0,
                            size,
                            colors.1.opacity(0.28),
                            cx,
                        );
                        view.set_runs(runs, cx);
                        view
                    });
                    self.entities.push(Some(entity));
                }
                Block::Code { text, .. } => {
                    let text = text.trim_end().to_string();
                    let entity = cx.new(|cx| {
                        let mut view = SelectableText::new(
                            id,
                            owner.clone(),
                            text,
                            colors.0,
                            (base_size - 1.0).max(9.0),
                            colors.1.opacity(0.28),
                            cx,
                        );
                        view.set_monospace(true, cx);
                        view
                    });
                    self.entities.push(Some(entity));
                }
                Block::Rule => self.entities.push(None),
            }
        }
    }

    pub fn render(&self, theme: &Theme) -> Div {
        let mut column = div().flex().flex_col().gap_2().w_full().min_w(px(0.));
        for (index, block) in self.blocks.iter().enumerate() {
            match block {
                Block::Text { size, quote, .. } => {
                    let Some(entity) = self.entities.get(index).and_then(Option::as_ref) else {
                        continue;
                    };
                    let mut el = div()
                        .w_full()
                        .min_w(px(0.))
                        .text_size(px(*size))
                        .child(entity.clone());
                    if *quote {
                        el = el
                            .pl_2()
                            .py_1()
                            .border_l_2()
                            .border_color(theme.colors.accent)
                            .bg(theme.colors.accent.opacity(0.07));
                    }
                    column = column.child(el);
                }
                Block::Code { lang, .. } => {
                    let Some(entity) = self.entities.get(index).and_then(Option::as_ref) else {
                        continue;
                    };
                    let mut card = div()
                        .w_full()
                        .min_w(px(0.))
                        .rounded(px(6.))
                        .bg(theme.colors.list)
                        .border_1()
                        .border_color(theme.colors.border)
                        .p_2()
                        .flex()
                        .flex_col()
                        .gap_1();
                    if !lang.trim().is_empty() {
                        card = card.child(
                            div()
                                .text_size(px(9.))
                                .text_color(theme.colors.muted_foreground)
                                .child(lang.to_uppercase()),
                        );
                    }
                    card = card.child(entity.clone());
                    column = column.child(card);
                }
                Block::Rule => {
                    column = column.child(
                        div()
                            .w_full()
                            .h(px(1.))
                            .my_2()
                            .bg(theme.colors.border),
                    );
                }
            }
        }
        column
    }
}

