use crate::MAX_QUERY_TEXT_BYTES;

/// The only persistent knowledge operations exposed to the assistant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnowledgeIntent {
    History,
    Cases,
    RepeatedProblems,
    Compare,
    Advice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnowledgeRecordKind {
    History,
    Case,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnowledgeQuestion<'a> {
    pub intent: KnowledgeIntent,
    /// Optional literal SQLite search term following a colon.
    pub keyword: Option<&'a str>,
    pub all_time: bool,
}

/// Route explicit history questions through a local, read-only path. The
/// keyword is opaque to the planner and must be bound as a query parameter.
pub fn classify_knowledge_question(question: &str) -> Option<KnowledgeQuestion<'_>> {
    let question = question.trim();
    let (prompt, keyword) = question
        .split_once([':', '：'])
        .map_or((question, None), |(prompt, keyword)| {
            (prompt, Some(keyword.trim()).filter(|text| !text.is_empty()))
        });
    let prompt = prompt.to_ascii_lowercase();
    let mentions = |keywords: &[&str]| keywords.iter().any(|keyword| prompt.contains(keyword));
    let history = mentions(&[
        "历史诊断",
        "诊断记录",
        "过去诊断",
        "诊断历史",
        "诊断档案",
        "diagnostic history",
        "past diagnoses",
        "past diagnostics",
        "diagnostic records",
        "previous diagnoses",
        "historical diagnostics",
        "historical diagnoses",
    ]);
    let cases = mentions(&[
        "案例库",
        "历史案例",
        "知识库",
        "过去案例",
        "knowledge base",
        "historical cases",
        "past cases",
        "saved cases",
        "case library",
    ]);
    let intent = if mentions(&[
        "重复问题",
        "反复出现的问题",
        "recurring issues",
        "recurring problems",
        "repeated problems",
    ]) {
        KnowledgeIntent::RepeatedProblems
    } else if history && mentions(&["对比", "比较", "compare", "comparison"]) {
        KnowledgeIntent::Compare
    } else if (history || cases)
        && mentions(&["建议", "进一步采集", "recommend", "advice", "collect next"])
    {
        KnowledgeIntent::Advice
    } else if cases {
        KnowledgeIntent::Cases
    } else if history {
        KnowledgeIntent::History
    } else {
        return None;
    };
    Some(KnowledgeQuestion {
        intent,
        keyword,
        all_time: mentions(&[
            "全部历史",
            "所有历史",
            "all time",
            "all-time",
            "entire history",
        ]),
    })
}

impl KnowledgeQuestion<'_> {
    /// Guard for direct callers that bypass the assistant text field.
    pub fn validate_text(question: &str) -> Result<(), &'static str> {
        if question.len() > MAX_QUERY_TEXT_BYTES || question.chars().any(char::is_control) {
            return Err("Knowledge questions exceed the text limit or contain control characters.");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_explicit_chinese_and_english_knowledge_questions() {
        assert_eq!(
            classify_knowledge_question("查询全部历史诊断：CPU"),
            Some(KnowledgeQuestion {
                intent: KnowledgeIntent::History,
                keyword: Some("CPU"),
                all_time: true,
            })
        );
        assert_eq!(
            classify_knowledge_question("Compare past diagnostics")
                .unwrap()
                .intent,
            KnowledgeIntent::Compare
        );
        assert_eq!(
            classify_knowledge_question("请根据知识库建议进一步采集的数据")
                .unwrap()
                .intent,
            KnowledgeIntent::Advice
        );
        assert_eq!(
            classify_knowledge_question("Summarize recurring problems")
                .unwrap()
                .intent,
            KnowledgeIntent::RepeatedProblems
        );
    }

    #[test]
    fn live_question_stays_on_its_existing_route() {
        assert!(classify_knowledge_question("过去几分钟为什么卡顿？").is_none());
        assert!(classify_knowledge_question("Compare CPU usage").is_none());
        assert!(classify_knowledge_question("What happened at 10:30?").is_none());
    }

    #[test]
    fn keyword_stays_literal_and_source_routing_ignores_it() {
        let question =
            classify_knowledge_question("Search saved cases: compare past diagnoses '%'").unwrap();
        assert_eq!(question.intent, KnowledgeIntent::Cases);
        assert_eq!(question.keyword, Some("compare past diagnoses '%'"));
        assert!(KnowledgeQuestion::validate_text(&"x".repeat(MAX_QUERY_TEXT_BYTES + 1)).is_err());
    }
}
