# AWS Continuum 조사 및 테스트 기록

AWS Continuum을 실제 계정에서 설정하고 소스 코드 스캔까지 시도한 기록입니다. 서비스 개념, 설정 절차, 테스트 방법, 겪은 문제를 정리했습니다.

- 테스트 리전: `us-west-2`
- 테스트 대상: 로컬 프로젝트 `agentic-work`의 소스 코드 (S3 integration 방식)
- 작성 시점: 2026-12-14

> 표기 규칙
> - **[확인]** 이 계정에서 직접 실행해서 확인한 내용입니다.
> - **[문서]** AWS 공식 문서에서 가져온 내용이며 직접 검증하지 않았습니다.
> - `<ACCOUNT_ID>`, `<EXTERNAL_ID>` 같은 값은 본인 값으로 바꿔서 사용합니다.

## 목차

1. [Continuum이란](#1-continuum이란)
2. [핵심 개념](#2-핵심-개념)
3. [사전 준비](#3-사전-준비)
4. [설정 절차 (S3 integration)](#4-설정-절차-s3-integration)
5. [테스트 방법](#5-테스트-방법)
6. [겪은 문제와 해결](#6-겪은-문제와-해결)
7. [Inspector와의 관계](#7-inspector와의-관계)
8. [비용과 보안 주의사항](#8-비용과-보안-주의사항)
9. [정리(삭제) 방법](#9-정리삭제-방법)
10. [남은 확인 사항](#10-남은-확인-사항)

---

## 1. Continuum이란

AWS CLI 도움말의 설명은 다음과 같습니다. **[확인]**

> AWS Continuum finds, validates, prioritizes, and remediates code vulnerabilities across the source repositories and AWS resources in your environments.

즉 **소스 코드 취약점**을 찾고, 검증하고, 우선순위를 매기고, 수정(패치 제안)까지 하는 서비스입니다. 문서 기준으로 세 가지 기능이 있습니다. **[문서]**

| 기능 | 설명 | 상태 |
|---|---|---|
| Code vulnerabilities | 소스 리포지토리를 스캔해 취약점을 찾고 패치를 제안 | 이 문서에서 테스트한 기능 |
| Penetration testing | 실행 중인 애플리케이션 대상 침투 테스트 | 미테스트 |
| Software supply chain | 패키지 정책과 의존성 결정 | Preview |

**아닌 것**: 컨테이너 이미지의 OS 패키지 CVE를 스캔하는 서비스가 아닙니다. 그 용도는 Amazon Inspector입니다 ([7장](#7-inspector와의-관계) 참고).

## 2. 핵심 개념

```
[소스 코드]  →  Integration  →  Environment  →  Scan  →  Findings → Issues → Patch
 (GitHub /       (연결 정보)     (무엇을, 얼마나      (실행)    (탐지)    (검증)   (수정 제안)
  GitLab /                        자주 스캔할지)
  S3 zip)
```

| 개념 | 설명 |
|---|---|
| **Integration** | 소스 제공자와의 연결입니다. 한 번 만들어 두고 여러 environment에서 재사용합니다. 계정 내에서 이름이 유일해야 합니다. |
| **Environment** | 스캔 대상(code sources), 스캔 주기, 패치 전달 방식을 정의합니다. 기본적으로 repository 10개까지 추가할 수 있습니다. |
| **Scan** | environment에 대한 실행 단위입니다. 상태는 `BUILDING` 등으로 진행됩니다. |
| **Finding / Issue** | 스캔이 찾은 취약점과, 검증을 거쳐 처리 대상이 된 항목입니다. |
| **Patch** | 수정안입니다. S3는 버킷의 `continuum-patches/`에 업로드하고, GitHub/GitLab은 PR/MR로 전달합니다. |

### Integration 유형 **[확인: CLI 도움말]**

| 유형 | 코드 취약점 | 침투 테스트 | 필요한 것 |
|---|---|---|---|
| GitHub | O | O | 브라우저 OAuth 승인 (CLI로 완결 불가) |
| GitLab | O | O | 액세스 토큰 (Private 프로젝트만 지원) |
| Amazon S3 | O | X | 버킷 + IAM 역할 + External ID |
| Azure DevOps | X | O | 콘솔에서 Entra 동의 (CLI `create-integration`에는 없음) |

### 엔드포인트와 CLI 버전 **[확인]**

- 엔드포인트: `https://continuum.us-west-2.api.aws`
- **AWS CLI 2.37.9에는 `continuum` 명령이 없었습니다.** 2.43.7로 올리자 생겼습니다.
- 도움말에 보이는 명령: `create/delete/list-environments`, `create/delete/list-integrations`, `create-code-scan`, `list-code-scans`, `get-code-scan`, `list-code-findings`, `list-code-issues`, `create-collector`, supply chain 관련 명령 등.

## 3. 사전 준비

### CLI 업그레이드 (macOS, 사용자 디렉터리 설치 예)

```bash
mkdir -p /tmp/awscli-up && cd /tmp/awscli-up
curl -sSfL -o AWSCLIV2.pkg https://awscli.amazonaws.com/AWSCLIV2.pkg
cat > choices.xml <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array><dict>
<key>choiceAttribute</key><string>customLocation</string>
<key>attributeSetting</key><string>/Users/<USER>/.local</string>
<key>choiceIdentifier</key><string>default</string>
</dict></array></plist>
EOF
installer -pkg AWSCLIV2.pkg -target CurrentUserHomeDirectory -applyChoiceChangesXML choices.xml
aws --version            # 2.43.7 이상
aws continuum help | head
```

> 이 환경에서는 `aws` 바이너리가 `~/bin/aws`(사용자 설치)와 `/usr/local/bin/aws`(구버전 2.27.56) 두 곳에 있었습니다. PATH 우선순위에 따라 어느 쪽이 실행되는지 확인하세요.

### 필요한 IAM 권한 **[문서]**

S3 integration을 만드는 주체에게 필요한 권한입니다. 테스트 계정은 `AdministratorAccess`를 사용했습니다.

- `continuum:CreateIntegration`, `ListIntegrations`, `GetIntegration`
- `continuum:CreateEnvironment` (environment ARN과 참조하는 모든 integration ARN에 대해)
- `iam:PassRole` — 통합 역할 하나에 한정하고 `iam:PassedToService = continuum.amazonaws.com` 조건 사용
- (콘솔) `iam:ListRoles`, `s3:ListAllMyBuckets`

## 4. 설정 절차 (S3 integration)

### 4-1. 스캔할 소스 준비

문서상 S3 소스는 **.zip 패키지**로 `code/` 접두사 아래에 올립니다. **[문서]**

시크릿 파일을 반드시 제외하세요. 이 테스트에서는 git 추적 파일 중 `.env*`, `config.json`, `*_config.json`, `.DS_Store`를 뺐고, 소스 코드와 빌드 파일(`.py .js .ts .sh .toml .yaml Dockerfile requirements*` 등)만 모았습니다.

```bash
cd <프로젝트>
STAGE=/tmp/continuum-stage/code && mkdir -p $STAGE
git ls-files -z \
  | grep -zvE '(^|/)(\.env[^/]*|config\.json|[^/]*_config\.json|\.DS_Store)$' \
  | grep -zE '\.(py|js|jsx|ts|tsx|sh|toml|txt|yaml|yml|sql)$|(^|/)Dockerfile$|(^|/)requirements[^/]*$|(^|/)package\.json$' \
  | xargs -0 -I{} rsync -R "{}" $STAGE/
(cd $STAGE && zip -qr ../app.zip .)

# 올리기 전에 시크릿류가 없는지 확인
unzip -l /tmp/continuum-stage/app.zip | grep -iE '\.env|config\.json' || echo "clean"
```

결과 **[확인]**: 553개 파일, zip 2.8MB.

### 4-2. 버킷 생성과 업로드

`git ls-files`는 커밋된 파일만 나옵니다. 커밋하지 않은 로컬 수정은 스캔 대상에서 빠집니다.

```bash
R=us-west-2; ACC=<ACCOUNT_ID>; B=continuum-src-$ACC-$R
aws s3api create-bucket --region $R --bucket $B \
  --create-bucket-configuration LocationConstraint=$R
aws s3api put-public-access-block --bucket $B --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket $B --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws s3api put-bucket-versioning --bucket $B --versioning-configuration Status=Enabled
aws s3 cp /tmp/continuum-stage/app.zip s3://$B/code/app.zip --region $R
```

버킷은 Continuum을 켠 계정과 같은 계정, 같은 리전이어야 합니다. **[문서]**

### 4-3. IAM 역할 생성

조건은 세 가지이며, 하나라도 어긋나면 integration 생성이 실패합니다. **[문서]**

1. 역할 경로가 `/continuum/integrations/` 입니다.
2. 신뢰 정책이 `continuum.amazonaws.com`을 신뢰하고 External ID를 요구합니다.
3. 권한 정책에서 `s3:ListBucket`은 **조건 없이** 부여합니다.

External ID는 직접 만든 임의 문자열입니다. 비밀번호처럼 취급하세요.

```bash
EXT=$(python3 -c 'import secrets;print("cv-"+secrets.token_hex(16))')   # 저장해 두세요

cat > trust-policy.json <<EOF
{"Version":"2012-10-17","Statement":[{
  "Sid":"ContinuumAccess","Effect":"Allow",
  "Principal":{"Service":"continuum.amazonaws.com"},
  "Action":"sts:AssumeRole",
  "Condition":{"StringEquals":{"sts:ExternalId":"$EXT"}}}]}
EOF

cat > integration-permissions.json <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"ListSourceBucket","Effect":"Allow","Action":["s3:ListBucket"],
  "Resource":"arn:aws:s3:::$B"},
 {"Sid":"ReadSourcePrefixes","Effect":"Allow",
  "Action":["s3:GetObject","s3:GetObjectVersion"],
  "Resource":["arn:aws:s3:::$B/code/*","arn:aws:s3:::$B/context/*"]},
 {"Sid":"DeliverContinuumPatches","Effect":"Allow",
  "Action":["s3:PutObject","s3:GetObject","s3:GetObjectVersion"],
  "Resource":"arn:aws:s3:::$B/continuum-patches/*"}]}
EOF

aws iam create-role --role-name ContinuumIntegrationRole-myapp \
  --path /continuum/integrations/ --assume-role-policy-document file://trust-policy.json
aws iam put-role-policy --role-name ContinuumIntegrationRole-myapp \
  --policy-name ContinuumIntegrationAccess --policy-document file://integration-permissions.json
aws iam get-role --role-name ContinuumIntegrationRole-myapp --query Role.Arn --output text
# → arn:aws:iam::<ACCOUNT_ID>:role/continuum/integrations/ContinuumIntegrationRole-myapp
```

IAM 변경은 전파에 시간이 걸립니다. 만들고 나서 10~15초 이상 기다리세요.

### 4-4. Integration 생성

**콘솔을 권장합니다** (이유는 [6장](#6-겪은-문제와-해결) 참고).

콘솔 입력값: <https://console.aws.amazon.com/continuum/> → Shared resources → Integrations → Add integration

| 항목 | 값 |
|---|---|
| Source provider | Amazon S3 |
| Name | 임의 이름 (이 테스트에서는 `continuum-s3`) |
| S3 bucket | 4-2에서 만든 버킷 |
| IAM role ARN | 4-3에서 확인한 ARN |
| External ID | 4-3의 `$EXT`와 **완전히 같은 값** |

CLI 형식은 아래와 같지만, 이 환경에서는 CLI가 거부되었습니다.

```bash
aws continuum create-integration --region $R --name my-s3 \
  --provider-configuration "s3={bucket=$B,roleArn=<ROLE_ARN>,externalId=$EXT}"
```

### 4-5. Environment 생성

```bash
INTEG=<integrationId>
aws continuum create-environment --region $R --name myapp --configuration \
  "{\"codeConfiguration\":{
      \"sourceConfiguration\":{\"s3Sources\":[{\"integrationId\":\"$INTEG\",\"codePrefix\":\"code/\"}]},
      \"environmentConfiguration\":{\"scanFrequency\":\"PT0H\"}}}"
```

- `scanFrequency`: `P1D`(기본), `P2D`, `P7D`, `PT0H`(주기 스캔 끔)
- **[확인]** `PT0H`로 만들어도 **환경 생성 직후 첫 스캔이 자동으로 시작됩니다** (`origin: SCHEDULED`). 스캔을 원하지 않는 상태로 환경만 만들 수는 없다고 봐야 합니다.
- 기본 `focusMode`는 `COMPREHENSIVE`로 설정되었습니다.

## 5. 테스트 방법

### 5-1. 연결 상태 확인 (읽기 전용, 안전)

```bash
aws continuum list-integrations --region $R
aws continuum get-integration   --region $R --integration-id $INTEG
aws continuum list-environments --region $R
aws continuum get-environment   --region $R --environment-id $ENV
```

### 5-2. 스캔 진행 확인

```bash
aws continuum list-code-scans --region $R --environment-id $ENV
aws continuum get-code-scan   --region $R --environment-id $ENV --scan-run-id $SCAN \
  --query 'scan.status' --output text
```

> 상태 필드는 `scan.status`입니다. `status`로 조회하면 `None`이 나옵니다. (모니터링 스크립트에서 실제로 틀렸던 부분입니다.)

### 5-3. 결과 조회

```bash
aws continuum list-code-findings --region $R --environment-id $ENV
aws continuum list-code-issues   --region $R --environment-id $ENV
# 상세: get-code-finding / get-code-issue / list-code-issue-artifacts
```

스캔이 끝난 뒤에도 findings가 issue로 처리되고 패치가 생성되는 데 시간이 더 걸릴 수 있습니다. **[문서]**

### 5-4. 수동 재스캔

```bash
aws continuum create-code-scan --region $R --environment-id $ENV
```

### 이번 테스트의 진행 상태 **[확인]**

| 단계 | 결과 |
|---|---|
| CLI 업그레이드 (2.37.9 → 2.43.7) | 완료. `continuum` 명령 사용 가능 |
| S3 버킷, zip 업로드, IAM 역할 | 완료 |
| Integration 생성 | 콘솔에서 성공 / CLI에서는 거부 |
| Environment 생성 | 성공. 첫 스캔 자동 시작 |
| 스캔 | 작성 시점에 `BUILDING` 상태. **결과는 이 문서에 포함되지 않았습니다.** |

## 6. 겪은 문제와 해결

### 6-1. `aws continuum`이 없음

- 증상: `Found invalid choice 'continuum'`
- 원인: CLI 2.37.9에 서비스 모델이 없었습니다.
- 해결: CLI를 2.43.7로 업그레이드했습니다.

### 6-2. CLI `create-integration`이 401/403

- 증상: HTTP 401 `{"message":"Unauthorized"}`, CloudTrail에는 `AccessDenied`(오류 메시지 없음)
- 입력값을 바꿔도 결과가 같았습니다. 외부 ID를 틀리게 넣거나, 존재하지 않는 버킷을 넣거나, 이름을 바꿔도 모두 401이었습니다. 요청이 입력 검증 이전에 거부된 것입니다.
- 배제한 원인: IAM 권한(`AdministratorAccess`), permissions boundary(없음), SCP(`FullAWSAccess`만), 임시 세션 자격 증명, CLI 버전.
- 같은 사용자로 `create-environment`는 성공했으므로 Continuum 전체가 막힌 것은 아닙니다.
- CloudTrail에 Continuum의 역할 assume 시도가 없었으므로, 서비스 내부까지 도달하지 못했습니다.
- **원인은 확인하지 못했습니다.** 콘솔에서는 같은 작업이 가능했습니다. CLI의 S3 integration 생성이 계정 측 허용이 필요한 경로이거나 호출 방식 차이일 가능성을 의심하지만 검증하지 못했습니다.
- 우회: 콘솔로 integration을 만들었습니다.

### 6-3. 콘솔 오류 "The supplied IAM role could not be assumed"

- 증상: `Verify it uses the /continuum/integrations/ path, trusts the Continuum service principal, and requires the supplied external ID.`
- 확인한 사실: 역할 경로, 신뢰 주체, 권한 정책은 문서와 같았습니다. 신뢰 정책의 External ID와 로컬에 저장한 값도 일치했습니다.
- 첫 시도에서 실패하고, External ID를 다시 입력하자 성공했습니다. 따라서 **입력된 External ID가 신뢰 정책 값과 달랐던 것**으로 판단합니다. 어떤 문자가 달랐는지는 확인하지 못했습니다.
- 교훈: External ID는 직접 입력하지 말고 복사해서 붙여넣으세요. 앞뒤 공백과 줄바꿈이 섞이지 않게 주의하세요.

### 6-4. 실수로 `create-environment`가 실행됨

- 진단하려고 호출한 `create-environment`는 읽기 요청이 아니라 **실제 생성**이었고, `probe-env`라는 환경이 만들어졌습니다. 바로 `delete-environment`로 삭제했습니다.
- 교훈: `create-*`, `delete-*`, `update-*`는 진단 목적이라도 실제로 실행됩니다. 읽기 전용 확인에는 `list-*`, `get-*`만 사용하세요.

## 7. Inspector와의 관계

원래 질문은 "Inspector가 ECR 이미지에서 찾은 취약점이 진짜 문제인가?"를 Continuum으로 검증할 수 있느냐였습니다. 조사 결과는 다음과 같습니다.

| | Amazon Inspector | AWS Continuum |
|---|---|---|
| 대상 | ECR 이미지, EC2, Lambda의 **패키지/OS CVE** | **소스 코드**의 취약점 |
| 입력 | 이미지 자체 | GitHub / GitLab / S3 소스 |
| 이 테스트의 결과 | `aws_context` 이미지에서 OS 패키지 CVE 270건 (openssl, glibc 등 30종) | 소스 스캔 진행 중 |

- **[확인]** Continuum의 integration 유형에는 ECR이나 Inspector 연동이 없습니다. Inspector findings를 가져와 검증하는 경로는 찾지 못했습니다.
- 따라서 Inspector의 OS 패키지 CVE가 실제 문제인지는 Continuum으로 판정할 수 없다고 판단합니다. 그 검증은 다음 방법이 맞습니다.
  1. 이미지에 해당 패키지 버전이 실제로 있는지 확인합니다 (`dpkg -l`).
  2. 베이스 이미지를 최신으로 다시 빌드해서 findings가 사라지는지 봅니다.
  3. 서비스가 외부 입력을 받는지 보고 도달 가능성을 판단합니다.
- Continuum은 이미지가 아니라 **그 이미지를 만든 소스 코드**의 취약점을 보는 도구로 보완적으로 쓰는 것이 맞습니다.

### Inspector 스캔 관련 참고 **[확인]**

- Inspector의 ECR 스캔은 기본 `DISABLED`였고 `aws inspector2 enable --resource-types ECR`로 켰습니다.
- 재스캔 기준이 7일이라, 오래된 이미지는 `INACTIVE (SCAN_ELIGIBILITY_EXPIRED)`로 스캔되지 않습니다. 리포지토리 단위 항목이 `ACTIVE`로 보여도 이미지 단위 스캔이 된 것은 아닙니다. findings가 0건이라고 안전하다는 뜻이 아닙니다.

## 8. 비용과 보안 주의사항

- **비용**: 문서상 종량제이며 보호하는 코드베이스 크기에 따른 요금과 추론 요금이 붙습니다. 정확한 금액은 확인하지 못했습니다. 환경을 만들면 첫 스캔이 즉시 시작되므로, 생성 전에 요금 구조를 확인하세요.
- **소스 코드가 AWS의 Continuum 서비스로 전달됩니다.** 올릴 파일을 직접 정하세요.
- **시크릿 제외**: `.env`, 인증 정보, 계정 ID와 ARN이 들어 있는 `config.json` 류는 올리지 마세요. git 추적 여부와 `.gitignore`만 믿지 말고, 추적 중인 설정 파일도 키 이름을 확인하세요.
- **External ID는 비밀값**입니다. 저장소, 이슈, 채팅에 붙여넣지 마세요. 이 문서에도 실제 값은 넣지 않았습니다.
- 버킷은 퍼블릭 액세스를 차단하고 암호화와 버전 관리를 켜세요.
- S3 방식의 패치는 버킷의 `continuum-patches/`에 쓰입니다. 역할에 쓰기 권한이 있는 이유입니다.

## 9. 정리(삭제) 방법

삭제는 되돌릴 수 없습니다. 순서가 중요합니다. environment가 참조하는 integration은 삭제할 수 없습니다. **[문서]**

```bash
# 1) environment → 2) integration 순서
aws continuum delete-environment --region $R --environment-id $ENV
aws continuum delete-integration --region $R --integration-id $INTEG

# 3) IAM 역할
aws iam delete-role-policy --role-name ContinuumIntegrationRole-myapp --policy-name ContinuumIntegrationAccess
aws iam delete-role --role-name ContinuumIntegrationRole-myapp

# 4) 버킷 (버전 관리가 켜져 있어 모든 버전과 delete marker를 지워야 비워집니다)
aws s3api delete-objects --bucket $B --delete "$(aws s3api list-object-versions --bucket $B \
  --query '{Objects: Versions[].{Key:Key,VersionId:VersionId}}' --output json)"
aws s3api delete-bucket --bucket $B --region $R
```

## 10. 남은 확인 사항

- 스캔 결과 (2026-12-14 완료): 소스 553개 파일 대상, 약 30분 소요(BUILDING 약 12분 + SCANNING 약 18분), findings 32건(CRITICAL 11, HIGH 6, MEDIUM 13, LOW 2), 전부 `SUBMITTED` 상태, issues 0건. 내용은 소스 코드 취약점 세부 정보라서 이 문서에 적지 않고 로컬 `findings.json`(git 제외)에 두었습니다. 이 findings들을 직접 검증하지는 않았습니다.
- 콘솔 environment 목록에서 `Continue setup`(침투 테스트 IAM 역할/도메인 설정 미완료) 경고가 표시됩니다. 코드 스캔 전용 environment라서 생기는 표시로 보이며 스캔에는 영향이 없었습니다.
- CLI `create-integration`이 401이 나는 정확한 원인. AWS Support에 문의하려면 요청 ID가 필요합니다. 재현하면서 `--debug`로 `x-amzn-RequestId`를 확보하세요.
- 요금이 실제로 얼마 청구되는지
- 컨테이너 OS 패키지 취약점을 Continuum이 다루는지 여부 (이번 조사에서는 그런 입력 경로를 찾지 못함)
- GitHub / GitLab integration과 PR 기반 패치 전달 (미테스트)
- 침투 테스트와 supply chain 기능 (미테스트)

## 참고 링크

- 사용자 가이드: <https://docs.aws.amazon.com/continuum/latest/userguide/>
- Integrations: <https://docs.aws.amazon.com/continuum/latest/userguide/integrations.html>
- 코드 취약점 시작하기: <https://docs.aws.amazon.com/continuum/latest/userguide/cv-getting-started.html>
- IAM 정책 예시: <https://docs.aws.amazon.com/continuum/latest/userguide/security_iam_id-based-policy-examples.html>
- IAM 문제 해결: <https://docs.aws.amazon.com/continuum/latest/userguide/security_iam_troubleshoot.html>
