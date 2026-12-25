//! The claimed device held to reference values of real ones, taken from
//! lds-capture (github.com/pwn-all/lds-capture): the engine that runs the
//! JavaScript, the processor that computes its floats, how deep its stack goes
//! and how fast it works. One quick pass; that project's three-run capture and
//! its GPU workloads stay there.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::bot_score::ClientSignals;
use crate::stack_fp::{Family, ua_family};

/// Measured by the probe under a phone User-Agent only.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DeviceSignals {
    /// Calls a plain recursion reaches on the page's main thread (iPhone UA).
    pub stack_depth: u32,
    /// lds-capture workloads by `name@version`: the faster of two runs, ms.
    pub speed: BTreeMap<String, f64>,
}

#[derive(Deserialize)]
struct Class {
    bench: HashMap<String, [f64; 2]>,
}

/// lds-capture's `src/app/speed-ranges.json`, copied as it is: per device
/// class the fastest and slowest median of real devices, ms.
static CLASSES: LazyLock<HashMap<String, Class>> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct Ranges {
        classes: HashMap<String, Class>,
    }
    serde_json::from_str::<Ranges>(include_str!("speed-ranges.json"))
        .expect("speed-ranges.json")
        .classes
});

/// JavaScriptCore on an iPhone (iOS 27.2, Safari and Chrome): 9271 calls, its
/// main thread having 1 MB of stack. WebKit on a Mac or Linux desktop reaches
/// 53,232.
const IPHONE_STACK: u32 = 9271;
/// lds-capture's tolerance: below this share of the fastest real device.
const TOO_FAST: f64 = 0.6;
const TOO_FAST_WORKLOADS: usize = 3;

/// The engine by what `Function.prototype.toString.call(null)` throws, as a
/// worker reports it: page scripts do not reach there.
fn engine_of(error: &str) -> Option<Family> {
    if error.contains("requires that 'this' be a Function") {
        Some(Family::Chromium)
    } else if error == "Type error" {
        Some(Family::WebKit)
    } else if error == "can't convert null to object" || error.contains("called on incompatible") {
        Some(Family::Firefox)
    } else {
        None
    }
}

fn engine_name(family: Family) -> &'static str {
    match family {
        Family::Chromium => "V8",
        Family::WebKit => "JavaScriptCore",
        Family::Firefox => "SpiderMonkey",
    }
}

/// Faster than any real phone on several workloads. `None` when not judged:
/// no phone UA, an engine the phones were not measured with, too few results.
/// Only "too fast" counts: the short warm-up, throttling, a hot phone and a
/// disabled JIT all make a run slower, never faster.
/// shortcut: logged only (`shadow=phone_speed`), 9 Android phones and 5
/// iPhones are too few to score by; give it points when the rule stays quiet
/// on real phones or the ranges cover more of them.
pub(crate) fn too_fast_for_a_phone(c: &ClientSignals, ua: &str) -> Option<bool> {
    let class = match (ua_family(ua)?, engine(c)?) {
        (Family::WebKit, Family::WebKit) if ua.contains("iPhone") => "ios-phone",
        (Family::Chromium, Family::Chromium) if ua.contains("Android") && ua.contains("Mobile") => {
            "android-phone"
        }
        _ => return None,
    };
    let bench = &CLASSES.get(class)?.bench;
    let ratios: Vec<f64> = c
        .device
        .speed
        .iter()
        .filter(|(_, ms)| **ms > 0.0)
        .filter_map(|(name, ms)| Some(ms / bench.get(name)?[0]))
        .collect();
    (ratios.len() >= TOO_FAST_WORKLOADS)
        .then(|| ratios.iter().filter(|r| **r < TOO_FAST).count() >= TOO_FAST_WORKLOADS)
}

fn engine(c: &ClientSignals) -> Option<Family> {
    let worker = c.contexts.worker.as_ref().filter(|_| c.contexts.reported)?;
    engine_of(&worker.to_string_error)
}

pub(crate) const REASON: &str = "Engine or hardware is not the claimed device's";
const ROSETTA: &str =
    "an x86 processor beside an Apple silicon GPU (or an Intel browser under Rosetta)";

/// The one finding a real, if rare, device gives too: it keeps its points and
/// says nothing about who opened the connection.
pub(crate) fn may_be_rosetta(reason: &str) -> bool {
    reason
        .strip_prefix(REASON)
        .is_some_and(|facts| facts.strip_prefix(": ") == Some(ROSETTA))
}

/// The facts that contradict the User-Agent's device, as one finding: the
/// strongest one's points, and 10 more beside a second.
/// `engine_contradicted`: the client hints already say the engine is not the
/// User-Agent's.
pub(crate) fn finding(
    c: &ClientSignals,
    ua: &str,
    engine_contradicted: bool,
) -> Option<(u32, String)> {
    let claimed = ua_family(ua)?;
    let engine = engine(c);
    let mut facts: Vec<(u32, String)> = Vec::new();
    if let Some(engine) = engine
        && engine != claimed
        && !engine_contradicted
    {
        facts.push((
            20,
            format!(
                "{} runs the JavaScript, the User-Agent's browser has {}",
                engine_name(engine),
                engine_name(claimed)
            ),
        ));
    }
    // Infinity - Infinity is a NaN with the sign bit set on x86 (top byte
    // 255) and clear on ARM. Chromebooks and emulators run Android on x86 and
    // say so nowhere in navigator.platform, which Chrome froze at "Linux
    // armv81", so an Android device is held to it only by an ARM client hint.
    if c.contexts.reported
        && c.contexts
            .worker
            .as_ref()
            .is_some_and(|w| w.nan_byte == 255)
    {
        let renderer = c.webgl.renderer.to_ascii_lowercase();
        if ["iPhone", "iPad", "iPod"].iter().any(|d| ua.contains(d)) {
            facts.push((20, "an x86 processor in an iPhone or iPad".into()));
        } else if ua.contains("Android") {
            if c.uach.split(':').next() == Some("arm") {
                facts.push((20, "an x86 processor, ARM by the client hints".into()));
            }
        } else if claimed == Family::Chromium
            && ua.contains("Macintosh")
            && renderer.contains("apple m")
        {
            facts.push((12, ROSETTA.into()));
        }
    }
    // Twice, because another iOS release moves the depth a little; V8 and
    // SpiderMonkey are judged by the engine rule.
    if ua.contains("iPhone")
        && engine == Some(Family::WebKit)
        && c.device.stack_depth > 2 * IPHONE_STACK
    {
        facts.push((
            20,
            format!(
                "a call stack {} deep, an iPhone's ends at {IPHONE_STACK}",
                c.device.stack_depth
            ),
        ));
    }
    let strongest = facts.iter().map(|f| f.0).max()?;
    let points = strongest + if facts.len() > 1 { 10 } else { 0 };
    let facts: Vec<String> = facts.into_iter().map(|f| f.1).collect();
    Some((points, format!("{REASON}: {}", facts.join("; "))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bot_score::{NavigatorView, detection_signal};

    const V8: &str = "Function.prototype.toString requires that 'this' be a Function";
    const JSC: &str = "Type error";
    const NSS: &str = "can't convert null to object";
    const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1";
    const ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36";
    const MAC_CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
    const FIREFOX: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";

    fn visit(engine: &str, nan_byte: u32) -> ClientSignals {
        let mut c = ClientSignals::default();
        c.contexts.reported = true;
        c.contexts.worker = Some(NavigatorView {
            to_string_error: engine.into(),
            nan_byte,
            ..Default::default()
        });
        c
    }
    fn points(c: &ClientSignals, ua: &str) -> u32 {
        finding(c, ua, false).map_or(0, |f| f.0)
    }

    #[test]
    fn real_devices_are_clean() {
        let mut iphone = visit(JSC, 127);
        iphone.device.stack_depth = IPHONE_STACK;
        assert_eq!(points(&iphone, IPHONE), 0);
        assert_eq!(points(&visit(V8, 127), ANDROID), 0);
        assert_eq!(points(&visit(NSS, 255), FIREFOX), 0);
        assert_eq!(points(&visit(V8, 255), MAC_CHROME), 0); // an Intel Mac
        // Nothing measured, a text no engine is known by, no browser UA.
        assert_eq!(points(&ClientSignals::default(), IPHONE), 0);
        assert_eq!(
            points(&visit("Cannot read properties of null", 0), IPHONE),
            0
        );
        assert_eq!(points(&visit(V8, 255), "curl/8.14"), 0);
    }

    #[test]
    fn a_foreign_engine_or_processor_is_found() {
        // Headless Chromium on a server as an iPhone.
        assert_eq!(points(&visit(V8, 255), IPHONE), 30);
        // The hints already said the engine: the processor alone.
        assert_eq!(finding(&visit(V8, 255), IPHONE, true).unwrap().0, 20);
        // Android on x86 is real (a Chromebook, an emulator), and Chrome says
        // "Linux armv81" there too; the client hint names the processor.
        let mut android = visit(V8, 255);
        android.js.platform = Some("Linux armv81".into());
        for (uach, found) in [("", 0), (":::", 0), ("x86:64::", 0), ("arm:64::", 20)] {
            android.uach = uach.into();
            assert_eq!(points(&android, ANDROID), found, "{uach}");
        }
        assert_eq!(points(&visit(NSS, 255), MAC_CHROME), 20);
        let mut mac = visit(V8, 255);
        mac.webgl.renderer =
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)".into();
        let (rosetta, reason) = finding(&mac, MAC_CHROME, false).unwrap();
        assert_eq!((rosetta, may_be_rosetta(&reason)), (12, true));
        mac.contexts.worker.as_mut().unwrap().to_string_error = NSS.into();
        assert!(!may_be_rosetta(
            &finding(&mac, MAC_CHROME, false).unwrap().1
        ));
        // Playwright's WebKit with an iPhone profile on an ARM Mac.
        let mut webkit = visit(JSC, 127);
        webkit.device.stack_depth = 53_233;
        assert_eq!(points(&webkit, IPHONE), 20);
        let (_, reason) = finding(&webkit, IPHONE, false).unwrap();
        assert_eq!(
            detection_signal(&reason).code,
            "consistency.device_reference"
        );
    }

    #[test]
    fn speed_is_judged_one_way_and_never_scored() {
        let timed = |engine: &str, share: f64| {
            let mut c = visit(engine, 127);
            for (name, [fastest, _]) in &CLASSES["android-phone"].bench {
                c.device.speed.insert(name.clone(), fastest * share);
            }
            c
        };
        let judge = |c: &ClientSignals| too_fast_for_a_phone(c, ANDROID);
        assert_eq!(judge(&timed(V8, 0.5)), Some(true));
        assert_eq!(judge(&timed(V8, 0.7)), Some(false));
        assert_eq!(judge(&timed(V8, 50.0)), Some(false));
        assert_eq!(judge(&timed(NSS, 0.5)), None); // no Firefox reference
        assert_eq!(too_fast_for_a_phone(&timed(V8, 0.5), MAC_CHROME), None);
        assert_eq!(judge(&visit(V8, 127)), None);
        assert_eq!(points(&timed(V8, 0.5), ANDROID), 0);
        // Two fast workloads and unknown names are no phone too fast.
        let mut two = timed(V8, 1.0);
        two.device.speed.insert("cpu.sort@1".into(), 1.0);
        two.device.speed.insert("cpu.matmul@1".into(), 1.0);
        two.device.speed.insert("made.up@1".into(), 1.0);
        assert_eq!(judge(&two), Some(false));
    }

    /// The probe times the workloads the ranges name.
    #[test]
    fn the_worker_times_known_workloads() {
        let worker = include_str!("../static-web/products/speed-worker.js");
        let names: Vec<&str> = worker
            .split("time(\"")
            .skip(1)
            .map(|s| s.split('"').next().unwrap())
            .collect();
        assert_eq!(names.len(), 5);
        for class in ["android-phone", "ios-phone"] {
            for name in &names {
                assert!(CLASSES[class].bench.contains_key(*name), "{class} {name}");
            }
        }
    }
}
