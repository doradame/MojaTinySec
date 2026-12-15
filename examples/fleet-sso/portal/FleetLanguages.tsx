// MojaTinySec · MIT
import { useLanguageContext } from "@contexts/LanguageContext";

export default function FleetLanguages() {
    const { locale, setLocale } = useLanguageContext();

    return (
        <div className="fleet-languages">
            {["it-IT", "en"].map((language) => (
                <button
                    key={language}
                    type="button"
                    lang={language}
                    aria-pressed={locale.split("-")[0] === language.split("-")[0]}
                    onClick={() => setLocale(language)}
                >
                    {language === "en" ? "English" : "Italiano"}
                </button>
            ))}
        </div>
    );
}
