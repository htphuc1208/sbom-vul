# Obfuscation prevalence in Maven Central JARs

| Population | sampled | scanned (>= 10 classes) | obfuscated | rate (95% Wilson CI) | bundling foreign code (>= 20 classes) | obfuscated among bundling |
|---|---:|---:|---:|---:|---:|---:|
| Popular libraries: random from the ecosyste.ms top 10,000 by dependents (latest version, main JAR) | 700 | 523 | 0 | 0.0% (0.0%–0.7%) | 142 | 0/142 (0.0%–2.6%) |
|  ↳ excluded | | errors 50, < 10 classes 127 | | | | |

## Flagged JARs (manual check needed)

| population | artifact | classes | short top-level | short-member classes / parsed | no SourceFile / parsed | signal |
|---|---|---:|---:|---:|---:|---|

## AAR (Android libraries) and real-world positive controls

| kind | artifact | jar inside AAR | classes | short top-level | short-member / parsed | name template | obfuscated |
|---|---|---|---:|---:|---:|---|---|
| sample | `com.badlogicgames.gdx:gdx-backend-android:1.14.2` | `classes.jar` | 118 | 0/51 | 0/80 | 0.02 `An…sic [AaaaaaaAaaaa] x1` | no |
| sample | `com.facebook.android:facebook-android-sdk:19.0.0` | `classes.jar` | 2 | 0/2 | 0/2 | 0.50 `Al…All [Aaa] x1` | no |
| sample | `com.bihe0832.android:lib-aaf-res:8.1.0` | `classes.jar` | 1 | 0/1 | 0/1 | 1.00 `Bu…fig [AaaaaAaaaaa] x1` | no |
| sample | `com.bihe0832.android:lib-qrcode:8.2.0` | `classes.jar` | 4 | 0/4 | 0/4 | 0.25 `Bu…fig [AaaaaAaaaaa] x1` | no |
| sample | `com.jakewharton:butterknife:10.2.3` | `classes.jar` | 1 | 0/1 | 0/1 | 1.00 `Bu…ife [AaaaaaAaaaa] x1` | no |
| sample | `org.microg.gms:play-services-basement:0.3.14.250932` | `classes.jar` | 122 | 0/61 | 0/80 | 0.02 `Gc…nts [AaaAaaaaaaaa] x1` | no |
| sample | `com.bihe0832.android:lib-adapter:8.2.0` | `classes.jar` | 55 | 0/34 | 0/55 | 0.03 `Bu…fig [AaaaaAaaaaa] x1` | no |
| sample | `io.coil-kt:coil:2.7.0` | `classes.jar` | 5 | 0/3 | 0/5 | 0.33 `Co…oil [Aaaa] x1` | no |
| sample | `com.bihe0832.android:lib-toast:8.2.0` | `classes.jar` | 5 | 0/2 | 0/5 | 0.50 `To…til [AaaaaAaaa] x1` | no |
| control | `com.applovin:applovin-sdk:13.7.1` | `classes.jar` | 896 | 80/490 | 37/80 | 0.00 `u6…u6 [a9] x1` | member-names |
| control | `com.applovin:applovin-sdk:13.7.1` | `libs/omsdk-android-1.6.2-release.jar` | 112 | 61/87 | 24/80 | 0.03 `Tr…ker [AaaaAaaaaa] x1` | class-names+member-names |
| control | `com.applovin:applovin-sdk:13.7.1` | `libs/shadow-dependencies.jar` | 424 | 0/198 | 0/80 | 0.01 `Di…che [AaaaAaaAaaaa] x1` | no |
| control | `com.appsflyer:af-android-sdk:7.0.4` | `classes.jar` | 357 | 0/286 | 4/80 | 0.88 `AF…SDK [AAa9aAAA] x252` | name-template |
| control | `com.unity3d.ads:unity-ads:4.22.0` | `classes.jar` | 2478 | 0/903 | 0/80 | 0.00 `Ut…ies [Aaaaaaaaa] x1` | no |
| control | `com.unity3d.ads:unity-ads:4.22.0` | `libs/omsdk-android-1.4.9-release.jar` | 83 | 42/66 | 25/80 | 0.03 `Tr…ker [AaaaAaaaaa] x1` | class-names+member-names |
