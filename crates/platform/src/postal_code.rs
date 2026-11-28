//! A Brazilian address found from its postal code (CEP), for an identity's details.
//!
//! Asked of ViaCEP (<https://viacep.com.br>), a free public service, only when the person
//! clicks "Fill in from the CEP" (AGENTS.md §4.1, rule 5): the request carries the eight
//! digits of the CEP and nothing else (no name, no vault, no other detail), over HTTPS, with no
//! redirects followed. The answer only fills empty fields the person then sees and can change.

use serde::Deserialize;

const SERVICE: &str = "https://viacep.com.br/ws/";

/// What the service knows of a CEP.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Address {
    pub street: String,
    pub complement: String,
    pub neighbourhood: String,
    pub city: String,
    /// The state's two letters (SP, RJ…).
    pub state: String,
}

/// Why no address came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// Not eight digits (with or without the dash): nothing was sent.
    NotACep,
    /// The service doesn't know this CEP.
    Unknown,
    /// No answer, or one that couldn't be read.
    Service(String),
}

impl std::fmt::Display for LookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotACep => f.write_str("not a CEP"),
            Self::Unknown => f.write_str("no address has this CEP"),
            Self::Service(why) => f.write_str(why),
        }
    }
}

/// The eight digits of a CEP typed as "01310-100", "01310100" or "01.310-100"; `None` when it
/// isn't one.
pub fn digits(cep: &str) -> Option<String> {
    let digits: String = cep.chars().filter(char::is_ascii_digit).collect();
    let others = cep
        .chars()
        .any(|c| !c.is_ascii_digit() && !matches!(c, '-' | '.' | ' '));
    (digits.len() == 8 && !others).then_some(digits)
}

/// The CEP written as Brazilians do: "01310-100".
pub fn shown(cep: &str) -> Option<String> {
    digits(cep).map(|d| format!("{}-{}", &d[..5], &d[5..]))
}

/// The address of `cep`. Blocks: call it off the UI thread. Sends nothing unless `cep` is a
/// CEP.
pub fn lookup(cep: &str) -> Result<Address, LookupError> {
    let digits = digits(cep).ok_or(LookupError::NotACep)?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .user_agent("vault-password-manager")
        .build()
        .into();
    let mut response = agent
        .get(format!("{SERVICE}{digits}/json/"))
        .call()
        .map_err(|e| LookupError::Service(e.to_string()))?;
    if !response.status().is_success() {
        return Err(LookupError::Service(format!(
            "the address service answered {}",
            response.status()
        )));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
        .map_err(|e| LookupError::Service(e.to_string()))?;
    parse(&body)
}

/// The service's answer, read strictly: short plain text in each field, a known state.
fn parse(body: &str) -> Result<Address, LookupError> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        erro: serde_json::Value,
        #[serde(default)]
        logradouro: String,
        #[serde(default)]
        complemento: String,
        #[serde(default)]
        bairro: String,
        #[serde(default)]
        localidade: String,
        #[serde(default)]
        uf: String,
    }
    let answer: Answer = serde_json::from_str(body)
        .map_err(|_| LookupError::Service("the address service's answer can't be read".into()))?;
    // `"erro": true` (or "true", as some answers have it): no such CEP.
    if answer.erro == serde_json::Value::Bool(true) || answer.erro == "true" {
        return Err(LookupError::Unknown);
    }
    let clean = |text: String| -> String {
        text.chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect::<String>()
            .trim()
            .to_owned()
    };
    let state = clean(answer.uf).to_ascii_uppercase();
    if !STATES.contains(&state.as_str()) || answer.localidade.trim().is_empty() {
        return Err(LookupError::Service(
            "the address service's answer has no city or state".into(),
        ));
    }
    Ok(Address {
        street: clean(answer.logradouro),
        complement: clean(answer.complemento),
        neighbourhood: clean(answer.bairro),
        city: clean(answer.localidade),
        state,
    })
}

/// Brazil's states and its federal district.
const STATES: [&str; 27] = [
    "AC", "AL", "AP", "AM", "BA", "CE", "DF", "ES", "GO", "MA", "MT", "MS", "MG", "PA", "PB", "PR",
    "PE", "PI", "RJ", "RN", "RS", "RO", "RR", "SC", "SP", "SE", "TO",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cep_is_eight_digits_however_it_is_typed() {
        assert_eq!(digits("01310-100").as_deref(), Some("01310100"));
        assert_eq!(digits("01310100").as_deref(), Some("01310100"));
        assert_eq!(digits("01.310-100").as_deref(), Some("01310100"));
        assert_eq!(shown("01310100").as_deref(), Some("01310-100"));
        for not in [
            "",
            "0131-100",
            "013101000",
            "01310-10a",
            "../../etc",
            "01310-100?x=1",
        ] {
            assert_eq!(digits(not), None, "{not}");
        }
        // Nothing goes out for something that isn't a CEP.
        assert_eq!(lookup("rua 1"), Err(LookupError::NotACep));
    }

    #[test]
    fn the_answer_is_read_strictly() {
        let found = parse(
            r#"{"cep":"01310-100","logradouro":"Avenida Paulista","complemento":"de 612 a 1510 - lado par",
               "bairro":"Bela Vista","localidade":"São Paulo","uf":"SP","ibge":"3550308"}"#,
        )
        .unwrap();
        assert_eq!(found.street, "Avenida Paulista");
        assert_eq!(found.neighbourhood, "Bela Vista");
        assert_eq!(found.city, "São Paulo");
        assert_eq!(found.state, "SP");
        assert_eq!(parse(r#"{"erro": true}"#), Err(LookupError::Unknown));
        assert_eq!(parse(r#"{"erro": "true"}"#), Err(LookupError::Unknown));
        assert!(matches!(parse("<html>"), Err(LookupError::Service(_))));
        assert!(matches!(
            parse(r#"{"localidade":"X","uf":"ZZ"}"#),
            Err(LookupError::Service(_))
        ));
        // Control characters are dropped and long text cut.
        let odd = parse(&format!(
            r#"{{"logradouro":"Rua\u0007 {}","localidade":"Cidade","uf":"rj"}}"#,
            "a".repeat(500)
        ))
        .unwrap();
        assert!(!odd.street.contains('\u{7}'));
        assert!(odd.street.chars().count() <= 120);
        assert_eq!(odd.state, "RJ");
    }
}
