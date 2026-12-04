import { describe, it, expect } from "vitest";
import { STRINGS, t } from "../src/i18n.js";

describe("browser i18n", () => {
  it("keeps 100% key parity across en, es, fr, and pt", () => {
    const enKeys = Object.keys(STRINGS.en).sort();
    for (const lang of ["es", "fr", "pt"]) {
      expect(Object.keys(STRINGS[lang]).sort()).toEqual(enKeys);
    }
  });

  it("interpolates placeholders across all four languages", () => {
    expect(t("saStepOf", { step: 2 }, "en")).toBe("Step 2 of 4");
    expect(t("saStepOf", { step: 2 }, "es")).toBe("Paso 2 de 4");
    expect(t("saStepOf", { step: 2 }, "fr")).toBe("Étape 2 sur 4");
    expect(t("saStepOf", { step: 2 }, "pt")).toBe("Passo 2 de 4");
  });
});
