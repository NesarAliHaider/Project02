*ঢাকা বিশ্ববিদ্যালয় · MSc in Information and Cybersecurity · গবেষণা প্রস্তাবনা · PurpleLoop · ১২ সপ্তাহের গবেষণা পরিকল্পনা*

# PurpleLoop: Autonomous, Verification-Driven Detection Engineering

সমন্বিত MSc প্রকল্প ও থিসিস প্রস্তাবনা · সংশোধিত ১২-সপ্তাহ সংস্করণ

## সারসংক্ষেপ

CTI-তে বর্ণিত আচরণ endpoint-এ পর্যবেক্ষণযোগ্য কি না, একটি Sigma rule সেটি শনাক্ত করে কি না এবং সেই rule চালালে স্বাভাবিক কাজে কত alert তৈরি হয়—এই তিন প্রশ্নের উত্তর একই evidence record-এ রাখা হবে। Windows Sysmon ও Event Log captures থেকে field profile তৈরি করে retrieval-সহ একটি স্থানীয় language model rule প্রস্তাব করবে। Offline replay-এর ফল rule সংশোধনে ব্যবহার হবে। আচরণের অর্থ অক্ষুণ্ন থাকা স্বাধীন variations-এ robustness পরীক্ষা করা হবে। শেষে একটি নির্দিষ্ট false-alert budget ও rule-count limit-এর মধ্যে সর্বোচ্চ যাচাইকৃত ATT&CK coverage দেওয়া rule portfolio নির্বাচন করা হবে।

## প্রকৌশল ও গবেষণার অবদান

প্রকৌশল অবদান একটি পুনরায় চালানো যায় এমন ব্যবস্থা, যেখানে CTI excerpt থেকে rule revision এবং matched event পর্যন্ত প্রমাণ অনুসরণ করা যায়। গবেষণা অবদান তিনটি paired comparison—feedback-এর প্রভাব, held-out variation-এ robustness এবং সমান alert budget-এ portfolio coverage। সাফল্য মানে protocol অনুযায়ী ফল মাপা ও ব্যাখ্যা করা। উন্নতির মাত্রা পরীক্ষা শেষে জানা যাবে।

## পরিধি ও পূর্বশর্ত

মূল campaign-এ ৮–১৫টি Windows technique/sub-technique ও প্রতি technique-এ ৩–৫টি স্বাধীন capture লক্ষ্য। পাঁচ-case MVP একটি মধ্যবর্তী milestone। পর্যাপ্ত স্বাধীন data থাকলে ৩০–৬০ technique-এর বিস্তার মূল blueprint-এর stretch target। অপরিবর্তিত stock demo দিয়ে pipeline smoke test করা যাবে। Thesis-এর empirical evidence আসবে labeled EVTX ও পৃথক benign exposure থেকে।

১২ সপ্তাহ পূর্ণ কাজের লক্ষ্য। প্রথম সপ্তাহ থেকেই corpus সংগ্রহ, software development এবং thesis লেখা পাশাপাশি চলবে। Capture ব্যবহারের অধিকার, বাস্তবসম্মত benign data, independent variation labels এবং researcher/সুপারভাইজারের review সময় schedule-এর প্রধান নির্ভরতা।

---

# গবেষণা প্রশ্ন ও পরীক্ষার মানদণ্ড

### মূল blueprint-এর নয়টি objective ও ছয়টি research question

O1 run-linked evidence, O2 observed-field capability profile, O3 retrieval-grounded Sigma synthesis, O4 executable verification, O5 bounded repair ও abstention, O6 robustness measurement, O7 budgeted selection, O8 reproducible local implementation এবং O9 baseline, ablation ও model-cost comparison।

| প্রশ্ন | পরীক্ষা ও hypothesis |
|--------|----------------------|
| RQ1 · Field grounding | একই CTI ও model-এ profile-সহ ও profile-বিহীন candidate তুলনা। অনুমান—observed field ও type constraint unsupported predicates কমাবে। |
| RQ2 · Detection quality | একই alert budget-এ applicable community Sigma ও PurpleLoop-এর held-out run recall এবং coverage তুলনা। পার্থক্য এবং uncertainty রিপোর্ট। |
| RQ3 · Repair | একই initial candidate-এ no repair, judge-only এবং replay feedback। দুই repair arm-এ সর্বোচ্চ দুই revision। Recall ও false alerts উভয়ের পরিবর্তন মাপা। |
| RQ4 · Robustness | পর্যালোচিত, অর্থ সংরক্ষিত recorded variants-এ hardening-সহ ও ছাড়া frozen rules তুলনা। একই উৎসের variants একই split-এ থাকবে। |
| RQ5 · Rule portfolio | একই candidate pool, weights, budget ও rule cap-এ naive ranking, greedy এবং ছোট pool-এর exact optimum তুলনা। |
| RQ6 · Resource trade-off | ১B–৮B model class থেকে অন্তত দুই runnable model/configuration। একই input, repair limit ও token budget-এ validity, recall, latency, memory ও failure মাপা। |

### সাহিত্যের সঙ্গে সম্পর্ক

RulePilot (PDF পৃ. ৮–১০) ও FoRGe (১১–১২) feedback-এর পূর্বকাজ। AutoSigma (১৩) heterogeneous validation এবং Ghaffarzadegan thesis (৭৯) alert outcome-ভিত্তিক refinement প্রস্তাব করে। CTI-REALM (১–৩) end-to-end benchmark। Uetz et al. (১৪–১৫) operational alert trade-off বোঝায়। তাই নতুনত্বের দাবি যাচাই হবে controlled comparison ও external validity দিয়ে।

---

# System architecture

### ১৩টি module-এর interface ও প্রত্যাশিত output

| Module | বাস্তবায়ন ও যাচাইযোগ্য output |
|--------|-------------------------------|
| M1 · Selector | CTI excerpt, technique ID, telemetry prerequisite ও coverage gap থেকে case manifest। |
| M2 · Run manager | Immutable run ID, configuration hash, stage status, retry ও resume। একই input পুনরায় দিলে duplicate evidence গণনা হবে না। |
| M3 · Emulation adapter | অনুমোদিত মানব-পরিচালিত range exercise বা প্রকাশিত emulation-এর recording ও execution manifest গ্রহণ। Autonomous workflow শুরু হবে evidence ingest থেকে। |
| M4 · Collector | Raw EVTX, source, timestamps, capture hash ও collector health manifest। |
| M5 · Profiler | Canonical JSONL/Parquet, field type, presence, non-null rate, source/version এবং independent behavior labels। |
| M6 · Retrieval | Versioned CTI, Sigma, ATT&CK ও schema references। Document ID, retrieved passage ও exclusion log সংরক্ষণ। |
| M7 · Synthesizer | Ollama structured output: Sigma YAML, evidence references, assumptions বা abstention reason। |
| M8 · Validator | pySigma parsing, field/type checks, Hayabusa replay, expected বনাম observed event IDs। সমর্থিত subset-এ Chainsaw cross-check। |
| M9 · Repair | Missed positive, benign match বা parse error থেকে সর্বোচ্চ দুই revision। Parent rule hash, feedback, stop reason সংরক্ষণ। |
| M10 · Hardener | Reviewed recorded variants ও benign formatting/schema fixtures-এ regression। Behavior-changing case আলাদা লেবেল। |
| M11 · Optimizer | Versioned candidate pool থেকে selected rules, budget consumption, uncovered cases ও solver status। |
| M12 · Dashboard/export | Streamlit-এ run timeline, evidence, আগে/পরের alert, coverage heatmap ও analyst-reviewed Sigma/SIEM export। |
| M13 · Audit/drift | Schema/config delta, missing fields, stale rule, review history ও regression status। |

---

# Data protocol ও experiment design

### Ground truth, leakage prevention এবং paired evaluation

#### Sampling ও ground truth

Windows process-creation দিয়ে ingestion যাচাই করে নির্বাচিত techniques-এর প্রয়োজনীয় অন্যান্য Windows event sources যোগ করা হবে। Development, validation এবং final test আলাদা capture/session/host-day অনুযায়ী ভাগ হবে। Source, license, host pseudonym, collector config, event record ID, timestamp এবং expected behavior evidence থাকবে। শুধু time window overlap label হিসেবে গ্রহণযোগ্য নয়। একটি capture-এ প্রত্যাশিত আচরণ স্বাধীন reviewer যাচাই করবেন; disagreement ও resolution নথিভুক্ত হবে।

Benign corpus-এ সাধারণ user activity, administration ও software maintenance অন্তর্ভুক্ত হবে। একই capture-এর রূপান্তর, duplicate records ও sibling variants split পেরোবে না। RAG index থেকে evaluation baseline rule ও near duplicate বাদ যাবে। Test labels generation বা tuning-এ যাবে না। Technique observability ও model abstention উভয়ের denominator প্রকাশ করা হবে।

#### Experimental arms

A: applicable community Sigma; B: direct one-shot LLM; C: full PurpleLoop। অতিরিক্ত paired comparison-এ initial candidate একই রেখে judge বনাম replay। চার ablation—RAG ছাড়া, repair ছাড়া, hardening ছাড়া এবং optimizer ছাড়া। Rule quality তুলনায় একই portfolio selector; selection algorithm তুলনায় একই candidate pool। Historical human-authored rule-কে analyst time-saving-এর baseline ধরা হবে না।

#### Metrics ও uncertainty

Validity = compatible rules / all candidates। Run recall = expected behavior ধরা পড়া runs / eligible positive runs। পৃথকভাবে সব enrolled runs-এর outcome দেখাতে হবে। Unique benign alerts প্রতি ১,০০০ host-hours-এর সঙ্গে raw numerator ও observed host-hours প্রকাশ হবে। Precision ও event FPR কেবল label ও denominator নির্ধারিত হলে। Robustness = detected / valid held-out variations।

প্রতি technique-এ numerator/denominator, paired difference, repair count, runtime, model usage ও peak memory। পর্যাপ্ত independent units থাকলে run বা host-day cluster ধরে bootstrap interval। অল্প sample-এ counts ও uncertainty-ই মুখ্য। শূন্য observed alert থেকে ভবিষ্যৎ zero risk দাবি করা হবে না।

---

# Optimization ও engineering specification

### Budget, provenance এবং reproducibility

#### Selection model

প্রতি rule r-এর জন্য validation captures থেকে verified technique set C(r) ও unique benign event set B(r) নিন। Binary xᵣ rule নির্বাচন, yₜ technique coverage এবং zₑ benign alert নির্দেশ করে। লক্ষ্য Σwₜyₜ সর্বাধিক করা। শর্ত: yₜ ≤ Σxᵣ যেখানে t ∈ C(r); zₑ ≥ xᵣ যেখানে e ∈ B(r); Σcₑzₑ ≤ ε এবং Σxᵣ ≤ k। Deduplication key হবে capture hash ও event record identity। Analyst incident grouping আলাদা sensitivity analysis।

Technique weight-এর default ১; বিকল্প weights validation-এর আগে নথিভুক্ত। Budget একই benign exposure-এ নির্ধারণ হবে। Greedy প্রতিবার feasible অতিরিক্ত coverage ও নতুন unique alerts দেখে নির্বাচন করবে। ছোট pool-এ exact solver চালিয়ে optimality gap দিন। Validation-এ নির্বাচিত portfolio freeze করে test-এ achieved coverage এবং budget violation দুটিই প্রকাশ করুন।

#### Data, API ও repository

SQLite-এ cases, runs, artifacts, rule_versions, evaluations, alerts, portfolios ও reviews; DuckDB/Parquet-এ event analytics। FastAPI-তে case import, replay job, run status, evaluation, portfolio ও review/export endpoints। Repository-তে `src/`, `configs/`, `schemas/`, `manifests/`, `rules/`, `tests/`, `reports/` ও `docs/`। Raw logs আলাদা access-controlled স্থানে থাকবে। API ও CLI একই validation logic ব্যবহার করবে।

Raw-to-derived hashes, ATT&CK snapshot, Sigma commit, prompt/model version, retrieval IDs, runner versions, label revision ও random seed প্রতিটি evidence bundle-এ থাকবে। Logs pseudonymize, CTI ও event text-কে data হিসেবে parse, generated output schema-validate এবং SIEM export-এ analyst approval। Offline CI-তে missing-field, duplicate, failed conversion, retry ও budget tests।

#### AI/ML ও integration

Retrieved evidence ছাড়া predicate হলে review flag। Candidate quality ranker-এর secondary experiment-এ validation labels ও static features দিয়ে logistic regression বা Random Forest-এর সঙ্গে simple ranking তুলনা। Data অপ্রতুল হলে learning curve ও অনিশ্চয়তা রিপোর্ট। Dashboard-এ anomaly/quality score সহায়ক তথ্য। Optional PostgreSQL, Elastic, Splunk ও Wazuh adapters-এর versioned interface ও compatibility matrix রাখা হবে।

---

# ১২ সপ্তাহের সমন্বিত roadmap

### একই সময়ে data, engineering ও thesis analysis এগোবে

| সপ্তাহ | কাজ ও সপ্তাহ শেষে গ্রহণযোগ্য প্রমাণ |
|--------|-------------------------------------|
| ১ | ৬টি প্রশ্ন, baselines, inclusion criteria, license, weights/budget units ও review protocol লিখিত। Independent capture inventory; thesis introduction draft। |
| ২ | M1–M4: selector, run manifest, recorded range evidence import। একটি case-এর raw hash, source ও expected event পুনরুদ্ধারযোগ্য। |
| ৩ | M5/M8: normalizer, field profile, community Sigma runner। Benign host-hour accounting ও split audit। |
| ৪ | পাঁচ-case MVP replay; corpus expansion পাশাপাশি। M6 retrieval index ও exclusion list, dashboard skeleton, methodology draft। |
| ৫ | M7 generation ও direct LLM baseline। Full campaign-এর ৮–১৫ technique-এর evidence inventory; unsupported cases লিখিত। |
| ৬ | M9 repair ও judge arm, abstention ও lineage। একই initial candidate-এ তিন outcome পুনরায় যাচাই। Model benchmark শুরু। |
| ৭ | M10 variation validation, independent labeling ও hardening। M11 exact ও greedy solver-এর known-answer tests। |
| ৮ | M11 portfolio comparison; M12 dashboard/export, M13 drift/audit। Cross-runner subset ও model cost runs। |
| ৯ | চার ablation, ranker pilot ও cross-model comparison validation split-এ। Labels, prompts, weights, thresholds এবং candidate pool freeze। |
| ১০ | Locked final evaluation। প্রতি run ও host-day-এ ফল, robustness, portfolio cost এবং failures সংরক্ষণ। |
| ১১ | Paired analysis, uncertainty, failure taxonomy, license-সাপেক্ষ artifact bundle। Independent rerun ও thesis results draft। |
| ১২ | Dashboard, demonstration, thesis, reproducibility instructions এবং journal manuscript draft জমা। Hypotheses supported/unsupported/অনির্ণীত হিসেবে রিপোর্ট। |

**Critical path:** capture ও label → runner agreement → frozen candidates → held-out evaluation। Data বা reviewer দেরি করলে public licensed captures ব্যবহার করুন, offline runs cache করুন এবং blocked target ও তার কারণ লিখুন। কোনো অসম্পূর্ণ test-কে সফল ধরে schedule পূর্ণ দেখানো যাবে না।

---

# Acceptance, deliverables ও প্রকাশনা

### ফলাফল যাচাই ও পরবর্তী গবেষণা

#### সমাপ্তির মানদণ্ড

একটি documented offline command-এ manifest থেকে profile, candidate, validation, repair, robustness, portfolio ও evidence report পাওয়া যাবে। প্রত্যেক alert থেকে run ID, event reference এবং rule hash পুনরুদ্ধারযোগ্য। Missing telemetry-তে explicit outcome, duplicate-free split, budget ও rule cap tests এবং analyst review log থাকতে হবে। Exact solver timeout হলে best-known objective ও status প্রকাশ করতে হবে।

#### জমা দেওয়ার উপকরণ

Source repository ও CI tests; range evidence ও capture import specification; licensed dataset বা manifest; labeled splits; RAG provenance; generated rules ও revision history; robustness report; portfolio ও coverage heatmap; dashboard ও export samples; thesis, demo এবং paper draft। Results table-এ প্রতিটি arm-এর validity, recall, unique false alerts/exposure, robustness, coverage, runtime ও resource profile থাকবে।

#### থিসিস ও journal strategy

অধ্যায়: ভূমিকা, literature review, requirements ও threat model, methodology, implementation, experimental setup, results, discussion, conclusion। Paper-এর primary outcomes হবে fixed-budget held-out recall, verified coverage ও variation robustness। Journal extension-এ দ্বিতীয় independent corpus, Linux/macOS, multi-event sequence, multi-host/EDR/cloud telemetry, backend portability, configuration drift ও downstream alert triage পরীক্ষা করা যাবে। Original blueprint-এর optional extensions এই সংস্করণেও গবেষণার পরবর্তী দিক।

#### নির্বাচিত উৎস

আপলোড করা Integrated Project and Thesis Blueprint §§১–১৭, PurpleLoop Literature Review পৃ. ১৮–১৯, CTI-REALM, RulePilot, FoRGe, AutoSigma, ARMS, Ghaffarzadegan thesis, LLMCloudHunter, SIGMERGE, AMIDES এবং deterministic BAS-to-rule synthesis। Implementation references: MITRE ATT&CK (attack.mitre.org), Sigma specification (sigmahq.io), Hayabusa (yamato-security.github.io/hayabusa), Chainsaw (github.com/WithSecureOpenSource/chainsaw), OTRF Security-Datasets, Ollama structured outputs ও DuckDB Parquet documentation।

> এই নথি একটি proposal। পূর্বের synthetic demo শুধু smoke test-এর evidence। Independent experimental results, supervisor approval এবং publication outcome ভবিষ্যৎ কাজের ওপর নির্ভরশীল।
