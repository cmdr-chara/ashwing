use super::Overview;
use phoenix_plugin_runtime::ui_icons;
use resvg::{
    tiny_skia::{Color, Pixmap, Transform},
    usvg,
};
use std::{
    mem::{size_of, zeroed},
    sync::OnceLock,
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, RECT},
        Graphics::Gdi::*,
    },
    core::w,
};

// Top-down BGRA for GDI. Decode the 2880 × 600 image once, outside the paint loop.
struct Bitmap {
    width: i32,
    height: i32,
    pixels: Vec<u8>,
}

impl Bitmap {
    fn from_pixmap(image: Pixmap) -> Self {
        let width = image.width() as i32;
        let height = image.height() as i32;
        let mut pixels = image.take();
        for pixel in pixels.chunks_exact_mut(4) {
            pixel.swap(0, 2);
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    unsafe fn paint(&self, dc: HDC, rect: RECT) -> bool {
        unsafe {
            let mut info: BITMAPINFO = zeroed();
            info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = self.width;
            info.bmiHeader.biHeight = -self.height;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            SetStretchBltMode(dc, HALFTONE);
            SetBrushOrgEx(dc, 0, 0, std::ptr::null_mut());
            let lines = StretchDIBits(
                dc,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                0,
                0,
                self.width,
                self.height,
                self.pixels.as_ptr().cast(),
                &info,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
            lines > 0
        }
    }
}

fn artwork() -> Option<&'static Bitmap> {
    static BANNER: OnceLock<Option<Bitmap>> = OnceLock::new();
    BANNER
        .get_or_init(|| {
            Pixmap::decode_png(ui_icons::FIRST_LIGHT_PNG)
                .ok()
                .map(Bitmap::from_pixmap)
        })
        .as_ref()
}

fn icon(action: &str, size: u32, background: u32) -> Option<Bitmap> {
    let source = ui_icons::action_svg(action)?.replace("currentColor", "#f2f3f5");
    let tree = usvg::Tree::from_str(&source, &usvg::Options::default()).ok()?;
    let mut image = Pixmap::new(size, size)?;
    let [_, r, g, b] = background.to_be_bytes();
    image.fill(Color::from_rgba8(r, g, b, 255));
    let scale = size as f32 / tree.size().width();
    resvg::render(
        &tree,
        Transform::from_scale(scale, scale),
        &mut image.as_mut(),
    );
    Some(Bitmap::from_pixmap(image))
}

fn rect(x: i32, y: i32, width: i32, height: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + width,
        bottom: y + height,
    }
}

unsafe fn label(dc: HDC, mut bounds: RECT, text: &str, size: i32, weight: u32, color: u32) -> bool {
    let text: Vec<u16> = text.encode_utf16().collect();
    unsafe {
        let font = CreateFontW(
            -size,
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            0,
            0,
            CLEARTYPE_QUALITY as u32,
            0,
            w!("Segoe UI"),
        );
        if font.is_null() {
            return false;
        }
        let previous = SelectObject(dc, font);
        if previous.is_null() {
            DeleteObject(font);
            return false;
        }
        SetBkMode(dc, TRANSPARENT as i32);
        SetTextColor(dc, color.swap_bytes() >> 8);
        let drawn = DrawTextW(
            dc,
            text.as_ptr(),
            text.len() as i32,
            &mut bounds,
            DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS,
        );
        SelectObject(dc, previous);
        DeleteObject(font);
        drawn > 0
    }
}

unsafe fn banner(dc: HDC, bounds: RECT, overview: &Overview, image: &Bitmap) -> bool {
    let height = bounds.bottom - bounds.top;
    let unit = |v: i32| (v * height + 70) / 140;
    let left = bounds.left + unit(24);
    let width = (bounds.right - bounds.left) * 57 / 100 - unit(24);
    let line = |y, h| rect(left, bounds.top + unit(y), width, unit(h));
    unsafe {
        // Cover the header at the artwork's aspect ratio. The destination
        // bitmap clips the excess on the longer axis after a resize.
        let artwork_width = bounds.right.max(height * image.width / image.height);
        let artwork_height = height.max(bounds.right * image.height / image.width);
        let artwork = rect(
            (bounds.right - artwork_width) / 2,
            (height - artwork_height) / 2,
            artwork_width,
            artwork_height,
        );
        image.paint(dc, artwork)
            && label(
                dc,
                line(20, 40),
                overview.title,
                unit(30),
                FW_BOLD,
                0xffffff,
            )
            && label(
                dc,
                line(64, 21),
                &overview.profile,
                unit(14),
                FW_SEMIBOLD,
                0xffffff,
            )
            && label(
                dc,
                line(93, 19),
                &overview.activity,
                unit(13),
                FW_NORMAL,
                0xe2dce8,
            )
    }
}

pub(super) fn create(
    parent: HWND,
    width: i32,
    height: i32,
    overview: &Overview,
    action: Option<&str>,
) -> Option<HBITMAP> {
    let icon;
    let image = if let Some(action) = action {
        icon = self::icon(action, width as u32, 0x202024)?;
        &icon
    } else {
        artwork()?
    };
    unsafe {
        let screen = GetDC(parent);
        if screen.is_null() {
            return None;
        }
        let dc = CreateCompatibleDC(screen);
        let bitmap = CreateCompatibleBitmap(screen, width, height);
        ReleaseDC(parent, screen);
        let previous = SelectObject(dc, bitmap);
        if previous.is_null() {
            DeleteDC(dc);
            DeleteObject(bitmap);
            return None;
        }
        let bounds = rect(0, 0, width, height);
        let drawn = if action.is_some() {
            image.paint(dc, bounds)
        } else {
            banner(dc, bounds, overview, image)
        };
        SelectObject(dc, previous);
        DeleteDC(dc);
        if !drawn {
            DeleteObject(bitmap);
            return None;
        }
        Some(bitmap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_ui::overview::QUICK_ACTIONS;

    #[test]
    fn bundled_artwork_decodes_and_every_action_has_visible_ink() {
        let png = artwork().unwrap();
        assert_eq!((png.width, png.height), (2880, 600));
        for action in QUICK_ACTIONS {
            let bitmap = icon(action.action, 18, 0x202024).unwrap();
            assert!(
                bitmap.pixels.chunks_exact(4).any(|pixel| pixel[2] > 200),
                "{}",
                action.action
            );
        }
        assert!(icon("unknown", 18, 0x202024).is_none());
    }
}
