use gpui::{
    Bounds, PathBuilder, Pixels, Rgba, StrokeOptions, Window, canvas, div, linear_color_stop,
    linear_gradient, point, prelude::*, px, rgb, rgba,
};

/// GPU-accelerated area sparkline with dashed 80% threshold line (mirrors `#cpuSpark` & `#ramSpark`).
pub fn sparkline(values: Vec<f32>, stroke_color: Rgba, height_px: f32) -> impl IntoElement {
    let area_top = Rgba {
        r: stroke_color.r,
        g: stroke_color.g,
        b: stroke_color.b,
        a: 0.25,
    };
    let area_bot = Rgba {
        r: stroke_color.r,
        g: stroke_color.g,
        b: stroke_color.b,
        a: 0.01,
    };
    div()
        .w_full()
        .h(px(height_px))
        .child(
            canvas(
                move |_bounds, _window, _cx| {},
                move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx| {
                    let w = f32::from(bounds.size.width).max(1.0);
                    let h = f32::from(bounds.size.height).max(1.0);
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);

                    // 80% warning threshold line
                    let thresh_y = oy + h * 0.2;
                    let mut seg_x = ox;
                    while seg_x < ox + w {
                        let end_x = (seg_x + 6.0).min(ox + w);
                        let mut tb = PathBuilder::stroke(px(1.0));
                        tb.move_to(point(px(seg_x), px(thresh_y)));
                        tb.line_to(point(px(end_x), px(thresh_y)));
                        if let Ok(path) = tb.build() {
                            window.paint_path(path, rgba(0xD965708C));
                        }
                        seg_x += 11.0;
                    }

                    if values.is_empty() {
                        return;
                    }
                    let pts: Vec<(f32, f32)> = if values.len() == 1 {
                        let y = oy + h - (values[0].clamp(0.0, 100.0) / 100.0) * (h - 6.0) - 3.0;
                        vec![(ox, y), (ox + w, y)]
                    } else {
                        let step = w / ((values.len() - 1) as f32);
                        values
                            .iter()
                            .enumerate()
                            .map(|(i, v)| {
                                let x = ox + i as f32 * step;
                                let y =
                                    oy + h - (v.clamp(0.0, 100.0) / 100.0) * (h - 6.0) - 3.0;
                                (x, y)
                            })
                            .collect()
                    };

                    // Area fill
                    let mut ab = PathBuilder::fill();
                    ab.move_to(point(px(pts[0].0), px(oy + h)));
                    for (x, y) in &pts {
                        ab.line_to(point(px(*x), px(*y)));
                    }
                    ab.line_to(point(px(pts[pts.len() - 1].0), px(oy + h)));
                    ab.close();
                    if let Ok(area_path) = ab.build() {
                        window.paint_path(
                            area_path,
                            linear_gradient(
                                180.0,
                                linear_color_stop(area_top, 0.0),
                                linear_color_stop(area_bot, 1.0),
                            ),
                        );
                    }

                    // Line stroke
                    let mut lb = PathBuilder::stroke(px(2.0));
                    lb.move_to(point(px(pts[0].0), px(pts[0].1)));
                    for (x, y) in &pts[1..] {
                        lb.line_to(point(px(*x), px(*y)));
                    }
                    if let Ok(line_path) = lb.build() {
                        window.paint_path(line_path, stroke_color);
                    }
                },
            )
            .size_full(),
        )
}

/// GPU-accelerated radial disk donut ring (displays Free % with track + Gemini gradient arc).
pub fn disk_donut(free_pct: f32, track_color: Rgba, size_px: f32) -> impl IntoElement {
    let pct = free_pct.clamp(0.0, 100.0);
    div()
        .w(px(size_px))
        .h(px(size_px))
        .relative()
        .child(
            canvas(
                move |_b, _w, _cx| {},
                move |bounds: Bounds<Pixels>, _, window: &mut Window, _cx| {
                    let cx = f32::from(bounds.origin.x) + f32::from(bounds.size.width) * 0.5;
                    let cy = f32::from(bounds.origin.y) + f32::from(bounds.size.height) * 0.5;
                    let r = f32::from(bounds.size.width.min(bounds.size.height)) * 0.42;
                    let _ = StrokeOptions::default();

                    // Background full circle track
                    let segs = 64usize;
                    let mut tb = PathBuilder::stroke(px(11.0));
                    for i in 0..=segs {
                        let ang = (i as f32 / segs as f32) * std::f32::consts::TAU;
                        let px_x = cx + ang.cos() * r;
                        let px_y = cy + ang.sin() * r;
                        if i == 0 {
                            tb.move_to(point(px(px_x), px(px_y)));
                        } else {
                            tb.line_to(point(px(px_x), px(px_y)));
                        }
                    }
                    if let Ok(path) = tb.build() {
                        window.paint_path(path, track_color);
                    }

                    // Active free-space arc
                    if pct > 0.2 {
                        let sweep = (pct / 100.0) * std::f32::consts::TAU;
                        let arc_segs = ((pct / 100.0) * segs as f32).ceil().max(2.0) as usize;
                        let start_ang = -std::f32::consts::FRAC_PI_2;
                        let mut ab = PathBuilder::stroke(px(11.0));
                        for i in 0..=arc_segs {
                            let ang = start_ang + (i as f32 / arc_segs as f32) * sweep;
                            let px_x = cx + ang.cos() * r;
                            let px_y = cy + ang.sin() * r;
                            if i == 0 {
                                ab.move_to(point(px(px_x), px(px_y)));
                            } else {
                                ab.line_to(point(px(px_x), px(px_y)));
                            }
                        }
                        if let Ok(path) = ab.build() {
                            window.paint_path(
                                path,
                                linear_gradient(
                                    90.0,
                                    linear_color_stop(rgb(0x4285F4), 0.0),
                                    linear_color_stop(rgb(0x9B72CB), 1.0),
                                ),
                            );
                        }
                    }
                },
            )
            .size_full(),
        )
}
