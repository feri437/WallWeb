package app.wallweb.vpn.ui

/**
 * Offline country pin positions (latitude, longitude) for the
 * home globe: geographic centroids for large/common exit
 * countries, capital coordinates for the rest. Embedded data,
 * no network. Covers every ISO code an exit can report.
 */
object CountryCentroids {
    /** Iran: arc origin / home dot. */
    val IRAN: Pair<Double, Double> = 32.4 to 53.7

    private val byCode: Map<String, Pair<Double, Double>> = mapOf(
        "AD" to (42.5 to 1.52), "AE" to (24.2 to 54.3), "AF" to (33.9 to 67.7), "AG" to (17.05 to -61.8),
        "AI" to (18.2 to -63.07), "AL" to (41.33 to 19.83), "AM" to (40.1 to 44.9), "AO" to (-8.8 to 13.23),
        "AQ" to (-77.83 to 166.6), "AR" to (-38.4 to -63.6), "AS" to (-14.27 to -170.7), "AT" to (47.6 to 14.1),
        "AU" to (-25.3 to 133.8), "AW" to (12.5 to -69.97), "AX" to (60.1 to 19.95), "AZ" to (40.1 to 47.6),
        "BA" to (43.87 to 18.42), "BB" to (13.1 to -59.62), "BD" to (23.7 to 90.4), "BE" to (50.6 to 4.6),
        "BF" to (12.37 to -1.52), "BG" to (42.7 to 25.5), "BH" to (26.38 to 50.58), "BI" to (-3.38 to 29.37),
        "BJ" to (6.48 to 2.62), "BL" to (17.88 to -62.85), "BM" to (32.28 to -64.77), "BN" to (4.93 to 114.92),
        "BO" to (-16.5 to -68.15), "BQ" to (12.15 to -68.28), "BR" to (-14.2 to -51.9), "BS" to (25.08 to -77.35),
        "BT" to (27.47 to 89.65), "BW" to (-24.65 to 25.92), "BY" to (53.7 to 28.0), "BZ" to (17.5 to -88.2),
        "CA" to (56.1 to -106.3), "CC" to (-12.17 to 96.92), "CD" to (-4.3 to 15.3), "CF" to (4.37 to 18.58),
        "CG" to (-4.27 to 15.28), "CH" to (46.8 to 8.2), "CI" to (5.32 to -4.03), "CK" to (-21.23 to -159.77),
        "CL" to (-31.8 to -70.7), "CM" to (4.05 to 9.7), "CN" to (35.0 to 105.0), "CO" to (4.6 to -74.1),
        "CR" to (9.93 to -84.08), "CU" to (23.13 to -82.37), "CV" to (14.92 to -23.52), "CW" to (12.18 to -69.0),
        "CX" to (-10.42 to 105.72), "CY" to (35.17 to 33.37), "CZ" to (49.8 to 15.5), "DE" to (51.1 to 10.4),
        "DJ" to (11.6 to 43.15), "DK" to (56.3 to 9.5), "DM" to (15.3 to -61.4), "DO" to (18.47 to -69.9),
        "DZ" to (28.0 to 2.6), "EC" to (-2.17 to -79.83), "EE" to (58.6 to 25.0), "EG" to (26.8 to 30.8),
        "EH" to (27.15 to -13.2), "ER" to (15.33 to 38.88), "ES" to (40.2 to -3.6), "ET" to (9.03 to 38.7),
        "FI" to (63.2 to 25.9), "FJ" to (-18.13 to 178.42), "FK" to (-51.7 to -57.85), "FM" to (7.42 to 151.78),
        "FO" to (62.02 to -6.77), "FR" to (46.6 to 2.5), "GA" to (0.38 to 9.45), "GB" to (54.0 to -2.5),
        "GD" to (12.05 to -61.75), "GE" to (42.3 to 43.7), "GF" to (4.93 to -52.33), "GG" to (49.45 to -2.54),
        "GH" to (5.55 to -0.22), "GI" to (36.13 to -5.35), "GL" to (64.18 to -51.73), "GM" to (13.47 to -16.65),
        "GN" to (9.52 to -13.72), "GP" to (16.23 to -61.53), "GQ" to (3.75 to 8.78), "GR" to (39.1 to 21.8),
        "GS" to (-54.27 to -36.53), "GT" to (14.63 to -90.52), "GU" to (13.47 to 144.75), "GW" to (11.85 to -15.58),
        "GY" to (6.8 to -58.17), "HK" to (22.3 to 114.2), "HN" to (14.1 to -87.22), "HR" to (45.3 to 16.4),
        "HT" to (18.53 to -72.33), "HU" to (47.2 to 19.5), "ID" to (-2.2 to 118.0), "IE" to (53.2 to -8.2),
        "IL" to (31.0 to 34.9), "IM" to (54.15 to -4.47), "IN" to (21.1 to 78.0), "IO" to (-7.33 to 72.42),
        "IQ" to (33.2 to 43.7), "IR" to (32.4 to 53.7), "IS" to (65.0 to -18.7), "IT" to (42.8 to 12.8),
        "JE" to (49.18 to -2.11), "JM" to (17.97 to -76.79), "JO" to (31.95 to 35.93), "JP" to (36.2 to 138.3),
        "KE" to (0.5 to 37.9), "KG" to (42.9 to 74.6), "KH" to (12.7 to 105.0), "KI" to (1.42 to 173.0),
        "KM" to (-11.68 to 43.27), "KN" to (17.3 to -62.72), "KP" to (39.02 to 125.75), "KR" to (36.4 to 127.9),
        "KW" to (29.3 to 47.5), "KY" to (19.3 to -81.38), "KZ" to (48.2 to 66.9), "LA" to (19.9 to 102.5),
        "LB" to (33.88 to 35.5), "LC" to (14.02 to -61.0), "LI" to (47.15 to 9.52), "LK" to (7.9 to 80.7),
        "LR" to (6.3 to -10.78), "LS" to (-29.47 to 27.5), "LT" to (56.0 to 24.0), "LU" to (49.6 to 6.15),
        "LV" to (56.9 to 24.6), "LY" to (32.9 to 13.18), "MA" to (31.8 to -6.0), "MC" to (43.7 to 7.38),
        "MD" to (47.4 to 28.4), "ME" to (42.43 to 19.27), "MF" to (18.07 to -63.08), "MG" to (-18.92 to 47.52),
        "MH" to (7.15 to 171.2), "MK" to (41.98 to 21.43), "ML" to (12.65 to -8.0), "MM" to (21.9 to 96.0),
        "MN" to (46.9 to 103.8), "MO" to (22.2 to 113.54), "MP" to (15.2 to 145.75), "MQ" to (14.6 to -61.08),
        "MR" to (18.1 to -15.95), "MS" to (16.72 to -62.22), "MT" to (35.9 to 14.52), "MU" to (-20.17 to 57.5),
        "MV" to (4.17 to 73.5), "MW" to (-15.78 to 35.0), "MX" to (23.6 to -102.6), "MY" to (4.2 to 102.0),
        "MZ" to (-25.97 to 32.58), "NA" to (-22.57 to 17.1), "NC" to (-22.27 to 166.45), "NE" to (13.52 to 2.12),
        "NF" to (-29.05 to 167.97), "NG" to (9.6 to 7.5), "NI" to (12.15 to -86.28), "NL" to (52.2 to 5.3),
        "NO" to (64.5 to 11.5), "NP" to (28.4 to 84.1), "NR" to (-0.52 to 166.92), "NU" to (-19.02 to -169.92),
        "NZ" to (-41.8 to 172.8), "OM" to (21.5 to 55.9), "PA" to (8.97 to -79.53), "PE" to (-9.2 to -75.0),
        "PF" to (-17.53 to -149.57), "PG" to (-9.5 to 147.17), "PH" to (12.9 to 121.8), "PK" to (30.4 to 69.3),
        "PL" to (51.9 to 19.1), "PM" to (47.05 to -56.33), "PN" to (-25.07 to -130.08), "PR" to (18.47 to -66.11),
        "PS" to (31.5 to 34.47), "PT" to (39.6 to -8.0), "PW" to (7.33 to 134.48), "PY" to (-25.27 to -57.67),
        "QA" to (25.3 to 51.2), "RE" to (-20.87 to 55.47), "RO" to (45.9 to 25.0), "RS" to (44.0 to 20.8),
        "RU" to (60.0 to 90.0), "RW" to (-1.95 to 30.07), "SA" to (24.6 to 45.1), "SB" to (-9.53 to 160.2),
        "SC" to (-4.67 to 55.47), "SD" to (15.6 to 32.53), "SE" to (62.0 to 15.0), "SG" to (1.35 to 103.8),
        "SH" to (-15.92 to -5.7), "SI" to (46.05 to 14.52), "SJ" to (78.0 to 16.0), "SK" to (48.7 to 19.7),
        "SL" to (8.5 to -13.25), "SM" to (43.92 to 12.47), "SN" to (14.67 to -17.43), "SO" to (2.07 to 45.37),
        "SR" to (5.83 to -55.17), "SS" to (4.85 to 31.62), "ST" to (0.33 to 6.73), "SV" to (13.7 to -89.2),
        "SX" to (18.05 to -63.05), "SY" to (33.5 to 36.3), "SZ" to (-26.3 to 31.1), "TC" to (21.47 to -71.13),
        "TD" to (12.12 to 15.05), "TF" to (-49.35 to 70.22), "TG" to (6.13 to 1.22), "TH" to (15.9 to 101.0),
        "TJ" to (38.58 to 68.8), "TK" to (-9.37 to -171.23), "TL" to (-8.55 to 125.58), "TM" to (37.95 to 58.38),
        "TN" to (36.8 to 10.18), "TO" to (-21.13 to -175.2), "TR" to (38.9 to 35.2), "TT" to (10.65 to -61.52),
        "TV" to (-8.52 to 179.22), "TW" to (23.7 to 121.0), "TZ" to (-6.8 to 39.28), "UA" to (48.4 to 31.2),
        "UG" to (0.32 to 32.42), "UK" to (54.0 to -2.5), "UM" to (28.22 to -177.37), "US" to (39.8 to -98.6),
        "UY" to (-34.91 to -56.21), "UZ" to (41.4 to 64.6), "VA" to (41.9 to 12.45), "VC" to (13.15 to -61.23),
        "VE" to (6.4 to -66.6), "VG" to (18.45 to -64.62), "VI" to (18.35 to -64.93), "VN" to (14.1 to 108.3),
        "VU" to (-17.67 to 168.42), "WF" to (-13.3 to -176.17), "WS" to (-13.83 to -171.73), "YE" to (12.75 to 45.2),
        "YT" to (-12.78 to 45.23), "ZA" to (-29.0 to 24.7), "ZM" to (-15.42 to 28.28), "ZW" to (-17.83 to 31.05),
    )

    fun of(code: String?): Pair<Double, Double>? =
        code?.uppercase()?.let { byCode[it] }
}
