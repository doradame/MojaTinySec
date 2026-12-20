// MIT. Build-time branding for the pinned Authelia web tree. No browser scripts.
import { appendFileSync, copyFileSync, readFileSync, writeFileSync } from "node:fs";

const asset = name => new URL(name, import.meta.url);

function edit(file, before, after) {
    const source = readFileSync(file, "utf8");
    if (source.split(before).length !== 2) {
        throw new Error(`Review Fleet Guard branding against the new Authelia source in ${file}`);
    }
    writeFileSync(file, source.replace(before, after));
}

// Keep the upstream license headers and make the modified files identifiable.
for (const file of ["src/layouts/LoginLayout.tsx", "src/layouts/MinimalLayout.tsx"]) {
    edit(file, "@assets/images/user.svg?react", "@assets/images/fleet-shield.svg?react");
    edit(file, "        <div>\n            <AppBarLoginPortal", '        <div className="fleet-portal">\n            <AppBarLoginPortal');
    edit(file, 'className="flex min-h-[90vh] items-center justify-center text-center"', 'className="fleet-stage"');
    edit(file, '<div className="w-full p-2">{logo}</div>', `<div aria-hidden="true" className="fleet-emblem">
                            {logo}
                        </div>
                        <h1 className="fleet-name">Fleet Guard</h1>`);
    edit(file, '    }, [translate]);', '        document.title = `Fleet Guard · ${document.title}`;\n    }, [translate]);');
    edit(file, "import { ReactNode", "// Fleet Guard presentation by MojaTinySec.\nimport { ReactNode");
}

const header = "src/components/AppBarLoginPortal.tsx";
edit(header, "import AppBarItemAccountSettings", "// Fleet Guard presentation by MojaTinySec.\nimport AppBarItemAccountSettings");
copyFileSync(asset("FleetLanguages.tsx"), "src/components/FleetLanguages.tsx");
edit(header, 'import AppBarItemLanguage from "@components/AppBarItemLanguage";',
    'import FleetLanguages from "@components/FleetLanguages";');
edit(header, `<AppBarItemLanguage
                    localeCurrent={props.localeCurrent}
                    localeList={props.localeList}
                    onChange={props.onLocaleChange}
                />`, "<FleetLanguages />");
edit(header, '<div className="grow" />', '<div className="fleet-wordmark">MojaTinySec</div>');
edit("index.html", '<meta name="theme-color" content="#000000" />', `<!-- Fleet Guard presentation by MojaTinySec -->
        <meta name="theme-color" content="#0c1616" />
        <meta name="application-name" content="MojaTinySec Fleet Guard" />`);

// A square crop of the same mark for modern browsers. Retain the native ICO fallback.
const icon = readFileSync(asset("shield.svg"), "utf8")
    .replace('width="164" height="96" viewBox="0 0 164 96"', 'width="64" height="64" viewBox="48 14 68 68"');
writeFileSync("src/fleet-icon.svg", icon);
edit("index.html", '<link rel="icon" href="/favicon.ico" />', `<link rel="icon" href="/favicon.ico" />
        <link rel="icon" type="image/svg+xml" href="/src/fleet-icon.svg?no-inline" />`);

copyFileSync(asset("shield.svg"), "src/assets/images/fleet-shield.svg");
copyFileSync(asset("contours.svg"), "src/contours.svg");
appendFileSync("src/index.css", "\n" + readFileSync(asset("fleet.css"), "utf8"));

// Both languages describe the same opt-in lifetime set in authelia.yml.
const firstFactor = "src/views/LoginPortal/FirstFactor/FirstFactorForm.tsx";
edit(firstFactor, "const { t: translate } = useTranslation();",
    "// Fleet Guard session duration.\n    const { i18n, t: translate } = useTranslation();");
edit(firstFactor, '{translate("Remember me")}',
    '{i18n.language.startsWith("it")\n                                        ? "Ricordami per 30 giorni"\n                                        : "Remember me for 30 days"}');
