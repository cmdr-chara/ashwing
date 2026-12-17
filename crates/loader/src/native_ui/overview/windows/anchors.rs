//! Read only Ashwing's named layout anchors on a dedicated COM apartment.
//! An element can have a real rectangle even when outside the scroll pane.

use super::{Overview, trace};
use std::{
    sync::mpsc::SyncSender,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{HWND, RECT},
        System::{Com::*, Variant::VARIANT},
        UI::Accessibility::*,
    },
    core::Result,
};

#[derive(Debug, PartialEq, Clone)]
pub(super) struct Layout {
    pub pane: RECT,
    pub banner: RECT,
    pub icons: Vec<Option<RECT>>,
}

fn sane(r: RECT) -> bool {
    [r.left, r.top, r.right, r.bottom]
        .iter()
        .all(|v| (-1_000_000..1_000_000).contains(v))
        && r.right - r.left > 1
        && r.bottom - r.top > 1
}

fn layout(
    pane: RECT,
    title: RECT,
    profile: RECT,
    counts: RECT,
    labels: &[Option<RECT>],
) -> Option<Layout> {
    if ![pane, title, profile, counts].into_iter().all(sane)
        || title.bottom > profile.top
        || profile.bottom > counts.top
        || title.left != profile.left
        || title.left != counts.left
        || title.right != profile.right
        || title.right != counts.right
    {
        return None;
    }
    let width = title.right - title.left;
    // The outer frame and the text column use the same flex gap. Measure it
    // in screen coordinates so rounding and display scale match the host.
    let inset = (profile.top - title.bottom).min(counts.top - profile.bottom);
    // At narrow widths the artwork must still cover all three native lines.
    // Rejecting these samples would eventually disconnect the observer.
    let text_height = counts.bottom - title.top;
    let height = (width * 5 / 24).clamp(text_height, text_height + 2 * inset);
    if !(240..=8192).contains(&width)
        || !(80..=1024).contains(&height)
        || height * 2 > width
        || height * 7 < width
    {
        return None;
    }
    let top = title.top - (height - text_height) / 2;
    let banner = RECT {
        top,
        bottom: top + height,
        ..title
    };
    // The header and icon slots share SECTION_GAP. Centered labels have
    // independent margins, so the first label cannot define the grid inset.
    let valid_label = |r: RECT| {
        sane(r) && r.top >= banner.bottom && r.left >= title.left + inset && r.right <= title.right
    };
    let icons = labels
        .iter()
        .map(|item| {
            let r = (*item)?;
            if !valid_label(r) {
                return None;
            }
            // A wrapped caption uses the same text style as the counts.
            let height = r.bottom - r.top;
            let size = if height > profile.bottom - profile.top {
                counts.bottom - counts.top
            } else {
                height
            };
            let left = r.left - inset;
            let top = r.top + (height - size) / 2;
            (size <= 96 && (size..=size * 2).contains(&inset)).then_some(RECT {
                left,
                right: left + size,
                top,
                bottom: top + size,
            })
        })
        .collect();
    Some(Layout {
        pane,
        banner,
        icons,
    })
}

fn header_line(rect: RECT, profile: RECT, before: bool) -> bool {
    sane(rect)
        && rect.left == profile.left
        && rect.right == profile.right
        && if before {
            rect.bottom <= profile.top
        } else {
            rect.top >= profile.bottom
        }
}

struct Anchors {
    pane: IUIAutomationElement,
    title: IUIAutomationElement,
    profile: IUIAutomationElement,
    counts: IUIAutomationElement,
    actions: Vec<Option<IUIAutomationElement>>,
}

impl Anchors {
    fn find(ui: &IUIAutomation, parent: HWND, data: &Overview) -> Option<Self> {
        unsafe {
            let root = ui.ElementFromHandle(parent).ok()?;
            let by_name =
                |name: &str| ui.CreatePropertyCondition(UIA_NamePropertyId, &VARIANT::from(name));
            let profiles = root
                .FindAll(TreeScope_Descendants, &by_name(&data.profile).ok()?)
                .ok()?;
            let (profile, profile_rect) = (0..profiles.Length().ok()?).find_map(|i| {
                let node = profiles.GetElement(i).ok()?;
                let rect = node.CurrentBoundingRectangle().ok()?;
                sane(rect).then_some((node, rect))
            })?;
            // The page column is the profile's Group. Its parent Pane clips
            // the scrolled column. Exclude the modal title and the sidebar.
            let walker = ui.ControlViewWalker().ok()?;
            let column = walker.GetParentElement(&profile).ok()?;
            let pane = if column.CurrentControlType().ok()? == UIA_GroupControlTypeId {
                walker.GetParentElement(&column).ok()?
            } else {
                column.clone()
            };
            if pane.CurrentControlType().ok()? != UIA_PaneControlTypeId
                || ui.CompareElements(&pane, &root).ok()?.as_bool()
            {
                return None;
            }
            let mut wanted = by_name(data.title).ok()?;
            for name in std::iter::once(data.activity.as_str()).chain(data.labels.iter().copied()) {
                wanted = ui.CreateOrCondition(&wanted, &by_name(name).ok()?).ok()?;
            }
            let cache = ui.CreateCacheRequest().ok()?;
            cache.AddProperty(UIA_NamePropertyId).ok()?;
            cache.AddProperty(UIA_BoundingRectanglePropertyId).ok()?;
            let elements = column
                .FindAllBuildCache(TreeScope_Descendants, &wanted, &cache)
                .ok()?;
            let mut matching = std::collections::HashMap::new();
            for i in 0..elements.Length().ok()? {
                let element = elements.GetElement(i).ok()?;
                let Ok(rect) = element.CachedBoundingRectangle() else {
                    continue;
                };
                let name = element.CachedName().ok()?.to_string();
                // Exclude the breadcrumb with the same accessible name.
                let valid = if name == data.title {
                    header_line(rect, profile_rect, true)
                } else if name == data.activity {
                    header_line(rect, profile_rect, false)
                } else {
                    sane(rect) && rect.top >= profile_rect.bottom && rect.left > profile_rect.left
                };
                if valid {
                    matching.insert(name, element);
                }
            }
            Some(Self {
                pane,
                title: matching.remove(data.title)?,
                profile,
                counts: matching.remove(&data.activity)?,
                actions: data
                    .labels
                    .iter()
                    .map(|name| matching.remove(*name))
                    .collect(),
            })
        }
    }

    fn read(&self, data: &Overview) -> Option<Layout> {
        unsafe {
            if self.title.CurrentName().ok()?.to_string() != data.title
                || self.profile.CurrentName().ok()?.to_string() != data.profile
                || self.counts.CurrentName().ok()?.to_string() != data.activity
            {
                return None;
            }
            let labels = self
                .actions
                .iter()
                .map(|node| node.as_ref()?.CurrentBoundingRectangle().ok())
                .collect::<Vec<_>>();
            layout(
                self.pane.CurrentBoundingRectangle().ok()?,
                self.title.CurrentBoundingRectangle().ok()?,
                self.profile.CurrentBoundingRectangle().ok()?,
                self.counts.CurrentBoundingRectangle().ok()?,
                &labels,
            )
        }
    }
}

pub(super) type Sample = (Instant, Option<RECT>, Option<Layout>);

fn observe(parent: usize, data: Overview, tx: SyncSender<Sample>) -> Result<()> {
    let ui: IUIAutomation =
        unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)? };
    let mut anchors = None;
    let mut misses = 0;
    const MAX_MISSES: usize = 12;
    while misses < MAX_MISSES {
        if anchors.is_none() {
            anchors = Anchors::find(&ui, HWND(parent as _), &data);
        }
        let sampled_at = Instant::now();
        let client = super::client_bounds(parent as _);
        let layout = anchors.as_ref().and_then(|a| a.read(&data));
        if layout.is_none() {
            anchors = None;
            misses += 1;
            if misses == MAX_MISSES {
                trace("UI Automation could not resolve the overview layout");
            }
        } else {
            misses = 0;
        }
        if tx.send((sampled_at, client, layout)).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(if misses == 0 { 50 } else { 150 }));
    }
    Ok(())
}

pub(super) fn watch(parent: usize, data: Overview, tx: SyncSender<Sample>) {
    unsafe {
        if CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() {
            if observe(parent, data, tx).is_err() {
                trace("UI Automation unavailable");
            }
            CoUninitialize();
        } else {
            trace("COM initialization failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::intersect;
    use super::*;

    #[test]
    fn distinguish_page_title_from_other_ashwing_labels() {
        // Accessibility rectangles from the Windows page, including the
        // collapsed sidebar, breadcrumb and degenerate accessibility nodes.
        let rect = |left, top, width, height| RECT {
            left,
            top,
            right: left + width,
            bottom: top + height,
        };
        let pane = rect(334, 120, 1145, 861);
        let profile = rect(558, 263, 696, 18);
        let counts = rect(558, 305, 696, 16);
        let action = rect(582, 410, 114, 18);
        let title = rect(558, 217, 696, 22);
        let titles = [
            RECT::default(),
            rect(105, 490, 204, 18),
            title,
            rect(97, 516, 220, 36),
            rect(350, 94, 1, 1),
            rect(350, 94, 1, 182),
            rect(350, 85, 58, 20),
        ];
        let matched = titles
            .into_iter()
            .filter(|r| header_line(*r, profile, true))
            .collect::<Vec<_>>();
        assert_eq!(matched, [title]);
        let page = layout(pane, matched[0], profile, counts, &[Some(action)]).unwrap();
        assert_eq!(page.banner, rect(558, 197, 696, 145));
        assert_eq!(page.icons, [Some(rect(558, 410, 18, 18))]);
    }

    #[test]
    fn quick_action_icons_follow_their_own_columns_and_wrapped_labels() {
        let rect = |left, top, width, height| RECT {
            left,
            top,
            right: left + width,
            bottom: top + height,
        };
        let pane = rect(0, 0, 950, 700);
        let title = rect(100, 32, 696, 22);
        let profile = rect(100, 78, 696, 18);
        let counts = rect(100, 120, 696, 16);
        let mut labels = [
            Some(rect(124, 210, 100, 16)),
            Some(rect(361, 210, 80, 16)),
            Some(rect(599, 210, 93, 16)),
            Some(rect(124, 238, 106, 32)),
            Some(rect(361, 246, 100, 16)),
            Some(rect(599, 246, 108, 16)),
        ];
        let page = layout(pane, title, profile, counts, &labels).unwrap();
        assert_eq!(
            page.icons,
            [
                Some(rect(100, 210, 16, 16)),
                Some(rect(337, 210, 16, 16)),
                Some(rect(575, 210, 16, 16)),
                Some(rect(100, 246, 16, 16)),
                Some(rect(337, 246, 16, 16)),
                Some(rect(575, 246, 16, 16)),
            ]
        );

        // With a narrow page the natural image height is shorter than the
        // header. Keep the layout valid so resize can recover without a remount.
        let narrow = |r: RECT| RECT {
            right: r.left + 480,
            ..r
        };
        let resized = layout(
            pane,
            narrow(title),
            narrow(profile),
            narrow(counts),
            &labels,
        )
        .unwrap();
        assert_eq!(resized.banner.top, title.top);
        assert_eq!(resized.banner.bottom, counts.bottom);
        assert_eq!(resized.icons[0], page.icons[0]);
        assert!(resized.icons[2].is_none());

        // Missing controls must never shift an SVG onto the next action.
        labels[0] = None;
        let partial = layout(pane, title, profile, counts, &labels).unwrap();
        assert!(partial.icons[0].is_none());
        assert_eq!(partial.icons[1..], page.icons[1..]);
        labels[3] = None;
        let missing_column = layout(pane, title, profile, counts, &labels).unwrap();
        assert_eq!(missing_column.icons[4..], page.icons[4..]);
        labels[0] = Some(rect(160, 210, 100, 16));
        let centered = layout(pane, title, profile, counts, &labels).unwrap();
        assert_eq!(centered.icons[0], Some(rect(136, 210, 16, 16)));
        assert_eq!(centered.icons[1], page.icons[1]);
    }

    #[test]
    fn scroll_clips_banner_and_missing_icon_slots_stay_empty() {
        let pane = RECT {
            left: 0,
            top: 120,
            right: 900,
            bottom: 760,
        };
        let line = |top, height| RECT {
            left: 40,
            top,
            right: 712,
            bottom: top + height,
        };
        let action = RECT {
            left: 64,
            right: 196,
            ..line(300, 18)
        };
        let result = layout(
            pane,
            line(80, 22),
            line(126, 18),
            line(168, 16),
            &[Some(action), None, Some(line(340, 18))],
        )
        .unwrap();
        let visible = intersect(result.banner, pane).unwrap();
        assert_eq!(visible.top, pane.top);
        assert_eq!(visible.bottom, result.banner.bottom);
        assert_eq!(result.icons[0].unwrap().right, 58);
        assert_eq!(&result.icons[1..], &[None, None]);
        assert!(intersect(line(-150, 140), pane).is_none());
        assert!(layout(pane, line(20, 1), line(30, 18), line(70, 16), &[]).is_none());
        assert!(layout(pane, line(20, 22), line(40, 18), line(70, 16), &[]).is_none());
    }
}
