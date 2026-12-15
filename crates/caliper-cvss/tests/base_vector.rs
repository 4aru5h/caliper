use caliper_cvss::{
    AttackComplexity, AttackVector, BaseVector, Impact, ParseError, PrivilegesRequired, Scope,
    UserInteraction,
};

/// Single-vector examples from <https://www.first.org/cvss/v3.1/examples>.
const FIRST_EXAMPLES: &[(&str, &str, &str)] = &[
    (
        "CVE-2013-0375",
        "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
        "6.4",
    ),
    (
        "CVE-2014-3566",
        "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "3.1",
    ),
    (
        "CVE-2012-1516",
        "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        "9.9",
    ),
    (
        "CVE-2009-0783",
        "AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L",
        "4.2",
    ),
    (
        "CVE-2012-0384",
        "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "7.2",
    ),
    (
        "CVE-2015-1098",
        "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "7.8",
    ),
    (
        "CVE-2014-0160",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "7.5",
    ),
    (
        "CVE-2014-6271",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "9.8",
    ),
    (
        "CVE-2008-1447",
        "AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N",
        "6.8",
    ),
    (
        "CVE-2014-2005",
        "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "6.8",
    ),
    (
        "CVE-2010-0467",
        "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
        "5.8",
    ),
    (
        "CVE-2012-1342",
        "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N",
        "5.8",
    ),
    (
        "CVE-2013-6014",
        "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H",
        "9.3",
    ),
    (
        "CVE-2019-7551",
        "AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H",
        "9.0",
    ),
    (
        "CVE-2009-0658",
        "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "7.8",
    ),
    (
        "CVE-2011-1265",
        "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "8.8",
    ),
    (
        "CVE-2014-2019",
        "AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "4.6",
    ),
    (
        "CVE-2015-0970",
        "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "8.8",
    ),
    (
        "CVE-2014-0224",
        "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "7.4",
    ),
    (
        "CVE-2012-5376",
        "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
        "9.6",
    ),
    (
        "CVE-2016-1645",
        "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "8.8",
    ),
    (
        "CVE-2016-2118",
        "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "6.8",
    ),
    (
        "CVE-2017-5942",
        "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "6.1",
    ),
    (
        "CVE-2018-18913",
        "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "7.8",
    ),
    (
        "CVE-2016-5558",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        "8.6",
    ),
    (
        "CVE-2016-5729",
        "AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
        "8.2",
    ),
    (
        "CVE-2015-2890",
        "AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H",
        "6.0",
    ),
    (
        "CVE-2018-3652",
        "AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "7.6",
    ),
];

const VALID: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";

fn every_vector() -> Vec<BaseVector> {
    let mut vectors = Vec::new();
    for &attack_vector in AttackVector::ALL {
        for &attack_complexity in AttackComplexity::ALL {
            for &privileges_required in PrivilegesRequired::ALL {
                for &user_interaction in UserInteraction::ALL {
                    for &scope in Scope::ALL {
                        for &confidentiality in Impact::ALL {
                            for &integrity in Impact::ALL {
                                for &availability in Impact::ALL {
                                    vectors.push(BaseVector {
                                        attack_vector,
                                        attack_complexity,
                                        privileges_required,
                                        user_interaction,
                                        scope,
                                        confidentiality,
                                        integrity,
                                        availability,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    vectors
}

#[test]
fn matches_the_published_first_examples() {
    for (cve, metrics, score) in FIRST_EXAMPLES {
        let vector: BaseVector = format!("CVSS:3.1/{metrics}").parse().unwrap();
        assert_eq!(vector.score().to_string(), *score, "{cve} {metrics}");
    }
}

#[test]
fn every_combination_round_trips_and_scores_in_range() {
    let vectors = every_vector();
    assert_eq!(vectors.len(), 2592);
    for vector in vectors {
        assert_eq!(vector.to_string().parse(), Ok(vector));
        let score = vector.score().value();
        assert!((0.0..=10.0).contains(&score), "{vector} scored {score}");
        let no_impact = [
            vector.confidentiality,
            vector.integrity,
            vector.availability,
        ]
        .iter()
        .all(|&impact| impact == Impact::None);
        assert_eq!(score == 0.0, no_impact, "{vector} scored {score}");
    }
}

#[test]
fn accepts_metrics_in_any_order() {
    let shuffled: BaseVector = "CVSS:3.1/A:N/I:L/C:L/S:C/UI:R/PR:N/AC:L/AV:N"
        .parse()
        .unwrap();
    assert_eq!(shuffled.to_string(), VALID);
}

#[test]
fn rejects_invalid_vectors() {
    let parse = |input: &str| input.parse::<BaseVector>().unwrap_err();

    assert_eq!(parse(""), ParseError::Prefix);
    assert_eq!(parse(&VALID.replace("3.1", "3.0")), ParseError::Prefix);
    assert_eq!(parse(&VALID.to_lowercase()), ParseError::Prefix);
    assert_eq!(
        parse(&format!("{VALID}/")),
        ParseError::Malformed(String::new())
    );
    assert_eq!(parse(&format!("{VALID}/AV:N")), ParseError::Duplicate("AV"));
    assert_eq!(
        parse(&format!("{VALID}/E:P")),
        ParseError::NotBaseMetric("E".into())
    );
    assert_eq!(
        parse(&format!("{VALID}/XX:N")),
        ParseError::UnknownMetric("XX".into())
    );
    assert_eq!(parse(&VALID.replace("/A:N", "")), ParseError::Missing("A"));
    assert_eq!(
        parse(&VALID.replace("AV:N", "AV:X")),
        ParseError::InvalidValue {
            metric: "AV",
            value: "X".into()
        }
    );
}

#[test]
fn serializes_as_the_vector_string() {
    let vector: BaseVector = VALID.parse().unwrap();
    let json = serde_json::to_string(&vector).unwrap();
    assert_eq!(json, format!("\"{VALID}\""));
    assert_eq!(serde_json::from_str::<BaseVector>(&json).unwrap(), vector);
    assert!(serde_json::from_str::<BaseVector>("\"CVSS:3.1/AV:N\"").is_err());
}
