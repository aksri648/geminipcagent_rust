use gpui::{Hsla, Rgba, linear_color_stop, linear_gradient, rgb, rgba};

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub is_dark: bool,
    pub bg: Rgba,
    pub sidebar: Rgba,
    pub panel: Rgba,
    pub card: Rgba,
    pub input_bg: Rgba,
    pub muted_bg: Rgba,
    pub border: Rgba,
    pub border_strong: Rgba,
    pub text: Rgba,
    pub text_2: Rgba,
    pub muted: Rgba,
    pub accent_blue: Rgba,
    pub accent_blue_bg: Rgba,
    pub accent_indigo: Rgba,
    pub accent_indigo_bg: Rgba,
    pub accent_purple: Rgba,
    pub accent_purple_bg: Rgba,
    pub accent_rose: Rgba,
    pub accent_rose_bg: Rgba,
    pub ok: Rgba,
    pub ok_bg: Rgba,
    pub warn: Rgba,
    pub warn_bg: Rgba,
    pub danger: Rgba,
    pub danger_bg: Rgba,
    pub code_bg: Rgba,
    pub term_bg: Rgba,
    pub term_fg: Rgba,
    pub term_border: Rgba,
    pub dark_cta_bg: Rgba,
    pub dark_cta_fg: Rgba,
    pub live_emerald: Rgba,
    pub live_emerald_bg: Rgba,
}

impl Theme {
    pub fn light() -> Self {
        Self {
            is_dark: false,
            bg: rgb(0xFFFFFF),
            sidebar: rgb(0xF4F6FB),
            panel: rgb(0xF8F9FD),
            card: rgb(0xFFFFFF),
            input_bg: rgb(0xF8F9FD),
            muted_bg: rgb(0xEAEEF7),
            border: rgb(0xE6EBF5),
            border_strong: rgb(0xDCE3F1),
            text: rgb(0x0F172A),
            text_2: rgb(0x475569),
            muted: rgb(0x64748B),
            accent_blue: rgb(0x4285F4),
            accent_blue_bg: rgb(0xEBF2FE),
            accent_indigo: rgb(0x6E63F5),
            accent_indigo_bg: rgb(0xEEF2FF),
            accent_purple: rgb(0x9B72CB),
            accent_purple_bg: rgb(0xF3EEFA),
            accent_rose: rgb(0xD96570),
            accent_rose_bg: rgb(0xFCECEF),
            ok: rgb(0x15803D),
            ok_bg: rgb(0xECFDF3),
            warn: rgb(0xC2410C),
            warn_bg: rgb(0xFFF7ED),
            danger: rgb(0xDC2626),
            danger_bg: rgb(0xFEF2F2),
            code_bg: rgb(0xF1F5F9),
            term_bg: rgb(0x0B1120),
            term_fg: rgb(0xE2E8F0),
            term_border: rgb(0x1E293B),
            dark_cta_bg: rgb(0x0F172A),
            dark_cta_fg: rgb(0xFFFFFF),
            live_emerald: rgb(0x10B981),
            live_emerald_bg: rgba(0x10B98124),
        }
    }

    pub fn dark() -> Self {
        Self {
            is_dark: true,
            bg: rgb(0x0B0F1A),
            sidebar: rgb(0x101626),
            panel: rgb(0x121A2C),
            card: rgb(0x182238),
            input_bg: rgb(0x0E1525),
            muted_bg: rgb(0x1E2942),
            border: rgb(0x24314D),
            border_strong: rgb(0x2D3B59),
            text: rgb(0xF1F5F9),
            text_2: rgb(0xCBD5E1),
            muted: rgb(0x94A3B8),
            accent_blue: rgb(0x60A5FA),
            accent_blue_bg: rgb(0x172544),
            accent_indigo: rgb(0x818CF8),
            accent_indigo_bg: rgb(0x1D2148),
            accent_purple: rgb(0xC084FC),
            accent_purple_bg: rgb(0x261D42),
            accent_rose: rgb(0xFB7185),
            accent_rose_bg: rgb(0x351927),
            ok: rgb(0x4ADE80),
            ok_bg: rgb(0x0F291E),
            warn: rgb(0xFBBF24),
            warn_bg: rgb(0x2E1F10),
            danger: rgb(0xF87171),
            danger_bg: rgb(0x2F151D),
            code_bg: rgb(0x0E1525),
            term_bg: rgb(0x0B1120),
            term_fg: rgb(0xE2E8F0),
            term_border: rgb(0x1E293B),
            dark_cta_bg: rgb(0xF1F5F9),
            dark_cta_fg: rgb(0x0F172A),
            live_emerald: rgb(0x10B981),
            live_emerald_bg: rgba(0x10B98124),
        }
    }

    pub fn gemini_bar(&self) -> gpui::Background {
        linear_gradient(
            90.0,
            linear_color_stop(rgb(0x4285F4), 0.0),
            linear_color_stop(rgb(0xD96570), 1.0),
        )
        .into()
    }

    pub fn cta_grad(&self) -> gpui::Background {
        linear_gradient(
            90.0,
            linear_color_stop(rgb(0x4285F4), 0.0),
            linear_color_stop(rgb(0xD96570), 1.0),
        )
        .into()
    }

    pub fn selection_bg(&self) -> Hsla {
        rgba(0x4285F455).into()
    }
}
