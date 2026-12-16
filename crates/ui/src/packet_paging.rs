pub const PACKET_PAGE_SIZE: usize = 256;
const PACKET_PAGES_BEHIND: usize = 1;
const PACKET_PAGES_AHEAD: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketPageWindow {
    pub first_page: usize,
    pub last_page: usize,
    pub keep_start: usize,
    pub keep_end: usize,
}

impl PacketPageWindow {
    pub fn contains(self, page: usize) -> bool {
        (self.keep_start..=self.keep_end).contains(&page)
    }
}

pub fn packet_page_window(
    first: usize,
    last_exclusive: usize,
    row_count: usize,
) -> Option<PacketPageWindow> {
    if row_count == 0 {
        return None;
    }
    let first = first.min(row_count - 1);
    let last_exclusive = last_exclusive.max(first + 1).min(row_count);
    let first_page = first / PACKET_PAGE_SIZE;
    let last_page = (last_exclusive - 1) / PACKET_PAGE_SIZE;
    let total_pages = (row_count - 1) / PACKET_PAGE_SIZE + 1;
    Some(PacketPageWindow {
        first_page,
        last_page,
        keep_start: first_page.saturating_sub(PACKET_PAGES_BEHIND),
        keep_end: last_page
            .saturating_add(PACKET_PAGES_AHEAD)
            .min(total_pages - 1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_window_starts_with_limited_prefetch() {
        let window = packet_page_window(0, 30, 16_333).unwrap();
        assert_eq!(window.first_page, 0);
        assert_eq!(window.last_page, 0);
        assert_eq!(window.keep_start, 0);
        assert_eq!(window.keep_end, 2);
    }

    #[test]
    fn page_window_follows_far_scroll_and_keeps_neighbors() {
        let window = packet_page_window(20_000, 20_030, 100_000).unwrap();
        assert_eq!(window.first_page, 78);
        assert_eq!(window.last_page, 78);
        assert_eq!(window.keep_start, 77);
        assert_eq!(window.keep_end, 80);
    }

    #[test]
    fn page_window_does_not_prefetch_past_the_last_page() {
        let window = packet_page_window(990, 1_000, 1_000).unwrap();
        assert_eq!(window.last_page, 3);
        assert_eq!(window.keep_end, 3);
        assert!(packet_page_window(0, 1, 0).is_none());
    }
}
