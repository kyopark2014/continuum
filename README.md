# AWS Continuum의 활용

AWS Continuum을 이용한 소스 코드 분석 방법을 설명합니다.

## 목차

1. [Continuum이란](#1-continuum이란)
2. [핵심 개념](#2-핵심-개념)
3. [사전 준비](#3-사전-준비)
4. [소스 코드를 S3에 저장 후 활용하기](#4-소스-코드를-s3에-저장-후-활용하기)
5. [GitHub 코드를 활용하기](#5-github-코드를-활용하기)
   - [Github Integration & Test](#github-integration--test)
6. [테스트 방법](#6-테스트-방법)
7. [겪은 문제와 해결](#7-겪은-문제와-해결)
8. [Inspector와의 관계](#8-inspector와의-관계)
9. [비용과 보안 주의사항](#9-비용과-보안-주의사항)
10. [정리(삭제) 방법](#10-정리삭제-방법)
11. [Environment에서 AWS Context의 활용](#11-environment에서-aws-context의-활용)
12. [남은 확인 사항](#12-남은-확인-사항)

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

Continuum은 컨테이너 이미지의 OS 패키지 CVE를 스캔하는 기능을 제공하지 않으며, 이 기능이 필요할 경우에는 Amazon Inspector를 활용합니다. ([8장](#8-inspector와의-관계) 참고).

## 2. 핵심 개념

```mermaid
flowchart LR
  A["소스 코드<br/>GitHub / GitLab / S3 zip"]
  B["Integration<br/>연결 정보"]
  C["Environment<br/>무엇을, 얼마나 자주 스캔할지"]
  D["Scan<br/>실행"]
  E["Findings<br/>탐지"]
  F["Issues<br/>검증"]
  G["Patch<br/>수정 제안"]

  A --> B --> C --> D --> E --> F --> G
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
- **AWS CLI 2.43.7 이상에서** `continuum` **명령을 사용할 수 있습니다.**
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

### 필요한 IAM 권한 **[문서]**

S3 integration을 만드는 주체에게 필요한 권한입니다. 

- `continuum:CreateIntegration`, `ListIntegrations`, `GetIntegration`
- `continuum:CreateEnvironment` (environment ARN과 참조하는 모든 integration ARN에 대해)
- `iam:PassRole` — 통합 역할 하나에 한정하고 `iam:PassedToService = continuum.amazonaws.com` 조건 사용
- (콘솔) `iam:ListRoles`, `s3:ListAllMyBuckets`

## 4. 소스 코드를 S3에 저장 후 활용하기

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

**콘솔을 권장합니다** (이유는 [7장](#7-겪은-문제와-해결) 참고).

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

## 5. GitHub 코드를 활용하기

S3에 zip을 올리는 대신 GitHub를 직접 연결하는 방법입니다.

**[확인]** 콘솔에서 GitHub App 승인만 하면 됩니다. IAM 역할·External ID가 필요 없어 S3 방식보다 설정이 단순합니다.

**[확인]** GitHub integration은 **특정 리포가 아니라 GitHub 계정(또는 org) 단위**로 연결됩니다. 어떤 리포를 스캔할지는 environment를 만들 때 고릅니다. 이 계정에는 Personal account `kyopark2014`를 연결했고, Continuum integration 이름도 `kyopark2014`로 등록했습니다.

**[확인]** Continuum은 **private 리포만** 지원합니다. public 리포로 environment를 만들면 `ValidationException`(공개 리포에 패치를 올리면 취약점이 공개된다는 이유)으로 거부됩니다. `kyopark2014/agentic-work`는 public이라 불가하고, GitHub 테스트 대상은 private 리포 `kyopark2014/cde-pilot`입니다 (`test_github_rep.py`).

### 5-1. S3 방식과의 차이

|             | S3                        | GitHub                            |
| ----------- | ------------------------- | --------------------------------- |
| 소스          | 버킷의 `code/*.zip`          | 계정에 속한 리포 (`owner/repository`)   |
| Integration | 버킷 + IAM 역할 + External ID | **계정 전체** OAuth (또는 org용 access token) |
| 패치 전달       | 버킷 `continuum-patches/`   | GitHub **PR**                     |
| 개인 계정 리포    | 해당 없음                     | OAuth + Personal account          |

개인 계정 리포는 **Access token 방식을 쓸 수 없습니다.** Access token은 GitHub organization 전용입니다. **[문서]**

### 5-2. 사전 확인

- Continuum 리전: `us-west-2` (엔드포인트 `https://continuum.us-west-2.api.aws`)
- AWS CLI 2.43.7 이상, `aws continuum help` 동작 (확인·스캔용)
- GitHub 계정으로 Continuum GitHub App을 설치·승인할 수 있어야 함
- 조직/네트워크에 IP allow list가 있으면 Continuum IP를 허용  
(`us-west-2`: `34.212.16.133`, `52.89.67.212`, `54.187.135.61`)

### 5-3. GitHub Integration 생성 (콘솔)

콘솔만으로 끝납니다. CLI로 만들려면 OAuth authorization code가 필요해서 콘솔이 맞습니다.

1. [AWS Continuum 콘솔](https://console.aws.amazon.com/continuum/) → **Shared resources** → **Integrations** → **Add integration**
2. **Source provider**: GitHub
3. **Name**: 계정 내 유일 이름. 이 계정에서는 `kyopark2014`로 등록함 **[확인]**
4. **Connect with**: **Authorize with GitHub**
5. **GitHub account**: **Personal account** (개인 계정. Organization이면 Organization)
6. GitHub App이 없으면 **Install GitHub app**으로 설치·승인. 이후 Continuum 콘솔로 복귀

승인 후에도 **Waiting for GitHub**이면 승인을 취소하고 다시 시작합니다. **[문서]**

생성 확인:

```bash
R=us-west-2
aws continuum list-integrations --region $R
# Name=kyopark2014 / Type=GITHUB 등 확인 후
INTEG=<integrationId>
aws continuum get-integration --region $R --integration-id $INTEG
```

### 5-4. Environment에 리포 등록

Integration은 계정 연결만 담당합니다. 스캔할 리포는 environment에서 지정합니다. Integration 생성 직후 콘솔이 **Create environment**로 이어지거나, **Environments** → **Create environment**에서 진행합니다.

| 항목 | 값 |
|---|---|
| Environment name | 예) `cde-pilot` |
| Integration | `kyopark2014` (5-3에서 만든 GitHub integration) |
| Repositories | 예) `kyopark2014/cde-pilot` (`owner/repository` 형식). 같은 integration으로 다른 리포도 선택 가능 |
| Scan frequency | Every day / 2 days / 7 days / Manual only |
| Automatically deliver remediation patches | 켜면 수정안을 **PR**로 제안 |

CLI 예:

```bash
R=us-west-2
INTEG=<integrationId>   # Name=kyopark2014

aws continuum create-environment --region $R --name cde-pilot --configuration \
  "{\"codeConfiguration\":{
      \"sourceConfiguration\":{\"repositorySources\":[{
          \"integrationId\":\"$INTEG\",
          \"repository\":\"kyopark2014/cde-pilot\"
      }]},
      \"environmentConfiguration\":{
          \"scanFrequency\":\"PT0H\",
          \"patchCreationPolicy\":\"ENABLED\"
      }}}"
```

- `repository`는 반드시 `owner/repository` 형식입니다.
- `scanFrequency`: `P1D`(매일), `P2D`, `P7D`, `PT0H`(Manual only)
- `patchCreationPolicy`: `ENABLED`면 issue 검증 후 PR 생성. 기본값은 `DISABLED`.
- S3와 같이 `PT0H`여도 **환경 생성 직후 첫 스캔이 자동으로 시작**됩니다. **[문서]**

환경 ID 확인:

```bash
aws continuum list-environments --region $R
ENV=<environmentId>
aws continuum get-environment --region $R --environment-id $ENV
```

### 5-5. 스캔·결과·재스캔

```bash
R=us-west-2
ENV=<environmentId>

# 스캔 목록 / 상태 (상태 필드는 scan.status)
aws continuum list-code-scans --region $R --environment-id $ENV
aws continuum get-code-scan --region $R --environment-id $ENV --scan-run-id $SCAN \
  --query 'scan.status' --output text

# findings / issues
aws continuum list-code-findings --region $R --environment-id $ENV
aws continuum list-code-issues   --region $R --environment-id $ENV

# 수동 재스캔
aws continuum create-code-scan --region $R --environment-id $ENV
```

패치를 켠 경우, issue가 처리되면 해당 리포에 Continuum이 PR을 엽니다. findings → issues → patch까지는 스캔 완료 후에도 시간이 더 걸릴 수 있습니다. **[문서]**

### 5-6. 정리 (GitHub)

environment가 참조 중이면 integration을 삭제할 수 없습니다. S3와 달리 버킷·IAM 역할은 없습니다.

```bash
aws continuum delete-environment --region $R --environment-id $ENV
aws continuum delete-integration --region $R --integration-id $INTEG
```

GitHub 쪽에서는 Continuum GitHub App 설치를 제거하거나, 더 이상 쓰지 않는 OAuth 앱 권한을 정리하면 됩니다.

### Github Integration & Test

이 계정에서 2026-12-18에 콘솔·`test_github_rep.py`로 확인한 내용입니다. **[확인]**

#### 확인한 사실

| 항목 | 내용 |
|---|---|
| Integration | 콘솔에서 간단히 생성. 이름 `kyopark2014`, Personal account **계정 전체** 연결 (특정 리포 지정 아님) |
| Integration ID | `01a2865fbee57d53a8e3e1f03066aeaa` (`GITHUB`) |
| Private only | public 리포(`kyopark2014/agentic-work`)로 environment 생성 시 `ValidationException` — Continuum은 private만 지원 |
| 테스트 대상 | private 리포 `kyopark2014/cde-pilot` |
| Environment | **새** 이름 `cde-pilot` (`01a2866b5ae1754f9d6d7cdfc4f757f9`). S3용 `agentic-work`는 재사용하지 않음 |
| 재실행 | 같은 이름 environment가 있으면 `create-environment`를 다시 하지 않음 |
| AWS context | 기존 Collector(`01a271d79624755caf4577a93740206d`, `ACTIVE`)를 연결. data-access role은 environment마다 **새로** 만듦 (`ContinuumCollectorDataAccess-cde-pilot`) |
| 첫 스캔 | environment 생성 직후 `origin: SCHEDULED`로 자동 시작. 진행 중이면 `create-code-scan`은 `ServiceQuotaExceededException`(환경당 in-progress 1개) |
| 스크립트 | `python test_github_rep.py [--findings] [--no-wait]` — 확인 없이 바로 실행. **이미 스캔 중이면 새 스캔을 만들지 않고 대기**. 상태·ID는 `config.json`의 `github` 키에 저장 |

#### 실행 흐름 (`test_github_rep.py`)

```mermaid
flowchart TD
  A["GitHub integration<br/>kyopark2014"] --> B["Collector ACTIVE<br/>계정당 1개"]
  B --> C{"env cde-pilot<br/>존재?"}
  C -->|없음| D["create-environment<br/>리포 cde-pilot"]
  C -->|있음| E["기존 env 재사용"]
  D --> F["Collector data-access role<br/>+ AssociateCollector"]
  E --> F
  F --> G{"스캔 진행 중?"}
  G -->|예| H["해당 스캔 대기"]
  G -->|아니오| I["create-code-scan"]
  I --> H
  H --> J["findings / issues<br/>findings_github.json"]
```

#### 현재 상태 (2026-12-18)

- Environment `cde-pilot` 생성·Collector association 완료.
- Scan `01a2866b65ed7e778776036436eba6d3` — 조회 시점 `BUILDING` (자동 시작분). 완료 후 `python test_github_rep.py --findings`로 결과 확인.
- 상세 AWS context 설정은 [11장](#11-environment에서-aws-context의-활용) 참고.

## 6. 테스트 방법

### 6-1. 연결 상태 확인 (읽기 전용, 안전)

```bash
aws continuum list-integrations --region $R
aws continuum get-integration   --region $R --integration-id $INTEG
aws continuum list-environments --region $R
aws continuum get-environment   --region $R --environment-id $ENV
```

### 6-2. 스캔 진행 확인

```bash
aws continuum list-code-scans --region $R --environment-id $ENV
aws continuum get-code-scan   --region $R --environment-id $ENV --scan-run-id $SCAN \
  --query 'scan.status' --output text
```

> 상태 필드는 `scan.status`입니다. `status`로 조회하면 `None`이 나옵니다. (모니터링 스크립트에서 실제로 틀렸던 부분입니다.)

### 6-3. 결과 조회

```bash
aws continuum list-code-findings --region $R --environment-id $ENV
aws continuum list-code-issues   --region $R --environment-id $ENV
# 상세: get-code-finding / get-code-issue / list-code-issue-artifacts
```

스캔이 끝난 뒤에도 findings가 issue로 처리되고 패치가 생성되는 데 시간이 더 걸릴 수 있습니다. **[문서]**

### 6-4. 수동 재스캔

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
| 스캔 | 2026-12-14 `SUCCEEDED` (12장 참고). findings 32건, issues 32건. 결과는 이 문서에 포함하지 않았습니다. |

## 7. 겪은 문제와 해결

### 7-1. `aws continuum`이 없음

- 증상: `Found invalid choice 'continuum'`
- 원인: CLI 2.37.9에 서비스 모델이 없었습니다.
- 해결: CLI를 2.43.7로 업그레이드했습니다.

### 7-2. CLI `create-integration`이 401/403

- 증상: HTTP 401 `{"message":"Unauthorized"}`, CloudTrail에는 `AccessDenied`(오류 메시지 없음)
- 입력값을 바꿔도 결과가 같았습니다. 외부 ID를 틀리게 넣거나, 존재하지 않는 버킷을 넣거나, 이름을 바꿔도 모두 401이었습니다. 요청이 입력 검증 이전에 거부된 것입니다.
- 배제한 원인: IAM 권한(`AdministratorAccess`), permissions boundary(없음), SCP(`FullAWSAccess`만), 임시 세션 자격 증명, CLI 버전.
- 같은 사용자로 `create-environment`는 성공했으므로 Continuum 전체가 막힌 것은 아닙니다.
- CloudTrail에 Continuum의 역할 assume 시도가 없었으므로, 서비스 내부까지 도달하지 못했습니다.
- **원인은 확인하지 못했습니다.** 콘솔에서는 같은 작업이 가능했습니다. CLI의 S3 integration 생성이 계정 측 허용이 필요한 경로이거나 호출 방식 차이일 가능성을 의심하지만 검증하지 못했습니다.
- 우회: 콘솔로 integration을 만들었습니다.

### 7-3. 콘솔 오류 "The supplied IAM role could not be assumed"

- 증상: `Verify it uses the /continuum/integrations/ path, trusts the Continuum service principal, and requires the supplied external ID.`
- 확인한 사실: 역할 경로, 신뢰 주체, 권한 정책은 문서와 같았습니다. 신뢰 정책의 External ID와 로컬에 저장한 값도 일치했습니다.
- 첫 시도에서 실패하고, External ID를 다시 입력하자 성공했습니다. 따라서 **입력된 External ID가 신뢰 정책 값과 달랐던 것**으로 판단합니다. 어떤 문자가 달랐는지는 확인하지 못했습니다.
- 교훈: External ID는 직접 입력하지 말고 복사해서 붙여넣으세요. 앞뒤 공백과 줄바꿈이 섞이지 않게 주의하세요.

### 7-4. 실수로 `create-environment`가 실행됨

- 진단하려고 호출한 `create-environment`는 읽기 요청이 아니라 **실제 생성**이었고, `probe-env`라는 환경이 만들어졌습니다. 바로 `delete-environment`로 삭제했습니다.
- 교훈: `create-*`, `delete-*`, `update-*`는 진단 목적이라도 실제로 실행됩니다. 읽기 전용 확인에는 `list-*`, `get-*`만 사용하세요.

## 8. Inspector와의 관계

원래 질문은 "Inspector가 ECR 이미지에서 찾은 취약점이 진짜 문제인가?"를 Continuum으로 검증할 수 있느냐였습니다. 조사 결과는 다음과 같습니다.

| | Amazon Inspector | AWS Continuum |
|---|---|---|
| 대상 | ECR 이미지, EC2, Lambda의 **패키지/OS CVE** | **소스 코드**의 취약점 |
| 입력 | 이미지 자체 | GitHub / GitLab / S3 소스 |
| 이 테스트의 결과 | `aws_context` 이미지에서 OS 패키지 CVE 270건 (openssl, glibc 등 30종) | 소스 스캔 완료, findings 32건 |

- **[확인]** Continuum의 integration 유형에는 ECR이나 Inspector 연동이 없습니다. Inspector findings를 가져와 검증하는 경로는 찾지 못했습니다.
- 따라서 Inspector의 OS 패키지 CVE가 실제 문제인지는 Continuum으로 판정할 수 없다고 판단합니다. 그 검증은 다음 방법이 맞습니다.
  1. 이미지에 해당 패키지 버전이 실제로 있는지 확인합니다 (`dpkg -l`).
  2. 베이스 이미지를 최신으로 다시 빌드해서 findings가 사라지는지 봅니다.
  3. 서비스가 외부 입력을 받는지 보고 도달 가능성을 판단합니다.
- Continuum은 이미지가 아니라 **그 이미지를 만든 소스 코드**의 취약점을 보는 도구로 보완적으로 쓰는 것이 맞습니다.

### Inspector 스캔 관련 참고 **[확인]**

- Inspector의 ECR 스캔은 기본 `DISABLED`였고 `aws inspector2 enable --resource-types ECR`로 켰습니다.
- 재스캔 기준이 7일이라, 오래된 이미지는 `INACTIVE (SCAN_ELIGIBILITY_EXPIRED)`로 스캔되지 않습니다. 리포지토리 단위 항목이 `ACTIVE`로 보여도 이미지 단위 스캔이 된 것은 아닙니다. findings가 0건이라고 안전하다는 뜻이 아닙니다.

## 9. 비용과 보안 주의사항

- **비용**: 문서상 종량제이며 보호하는 코드베이스 크기에 따른 요금과 추론 요금이 붙습니다. 정확한 금액은 확인하지 못했습니다. 환경을 만들면 첫 스캔이 즉시 시작되므로, 생성 전에 요금 구조를 확인하세요.
- **소스 코드가 AWS의 Continuum 서비스로 전달됩니다.** 올릴 파일을 직접 정하세요.
- **시크릿 제외**: `.env`, 인증 정보, 계정 ID와 ARN이 들어 있는 `config.json` 류는 올리지 마세요. git 추적 여부와 `.gitignore`만 믿지 말고, 추적 중인 설정 파일도 키 이름을 확인하세요.
- **External ID는 비밀값**입니다. 저장소, 이슈, 채팅에 붙여넣지 마세요. 이 문서에도 실제 값은 넣지 않았습니다.
- 버킷은 퍼블릭 액세스를 차단하고 암호화와 버전 관리를 켜세요.
- S3 방식의 패치는 버킷의 `continuum-patches/`에 쓰입니다. 역할에 쓰기 권한이 있는 이유입니다.

## 10. 정리(삭제) 방법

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

## 11. Environment에서 AWS Context의 활용

스캔은 코드만 보면 "이 취약점이 실제로 위험한가"를 판단하기 어렵습니다. AWS Continuum은 코드, 인프라, 업무 맥락을 함께 보고 탐지한 취약점의 심각도를 보정합니다. AWS context는 그중 **인프라 맥락**입니다. **[문서]** ([Adding AWS context](https://docs.aws.amazon.com/continuum/latest/userguide/cv-adding-context.html))

### 11-1. 어떤 질문에 답하는가

- 이 취약점에 네트워크로 도달할 수 있는가
- 실제로 배포되어 있는가
- 이 코드가 어디서 실행되는가
- 이 노드가 침해되면 공격자가 무엇에 접근할 수 있는가
- 자격 증명 상승이 가능한가

도달 가능성은 보안 그룹, 라우팅, 로드 밸런서, API 설정을 근거로 추론합니다. 형식적인 증명이 아니므로 **우선순위를 정하는 신호**로만 쓰고, 경로가 있다거나 없다는 보장으로 읽으면 안 됩니다. **[문서]**

### 11-2. 구성 요소

| 구성 요소 | 역할 |
|---|---|
| **Collector** | 코드가 실행되는 계정·리전에 만드는 수집기입니다. AWS Config 리소스, Lambda API, EKS 정보를 모읍니다. |
| **Collector data-access role** | environment 계정에 두는 고객 관리형 IAM 역할입니다. Continuum이 이 역할을 assume해서 collector 데이터 접근 권한을 확인합니다. |
| **Association** | 어느 environment가 어느 collector를 쓸지 연결합니다. |

수집 대상은 API Gateway, EC2 네트워크 리소스(VPC, 보안 그룹, 서브넷 등), IAM, ECS, EKS, ECR, ELB, RDS, DynamoDB, Lambda, S3, CloudFront, KMS, Secrets Manager, WAF 등 AWS Config 리소스 약 35종입니다. 추가로 Lambda 함수(API 폴링), EKS 객체(pod, deployment, node), ECR 컨테이너 이미지를 수집합니다. 전체 목록은 위 문서에서 확인하세요. **[문서]**

GitHub integration을 쓰면 리포지토리의 **CI 맥락**(workflow, action, 그 안의 환경 변수)도 함께 수집해서, 코드가 어떻게 빌드·배포되는지 파악합니다. S3 소스에는 해당하지 않습니다. **[문서]**

### 11-3. 설정 절차 (같은 계정)

1. **Collector 생성**: 콘솔 **Collectors**에서 AWS collector를 **Enable**하고 상태가 `Active`가 될 때까지 기다립니다. CLI는 `aws continuum create-collector`이며, AWS Config의 service-linked recorder를 만들어 인프라 변경 기록을 시작합니다. **[확인: CLI 도움말]**
2. **Data-access role 생성**: 신뢰 정책은 `continuum.amazonaws.com`을 허용하고, 조건으로 `aws:SourceAccount`(environment 계정)와 `aws:SourceArn`(해당 environment ARN)을 겁니다. 권한 정책에는 `continuum:GetCollectorDataAccessAuthorization`을 연결할 collector ARN마다 허용합니다. **[문서]**
3. **Association**: `aws continuum associate-collector`에 `environmentId`, `collectorArn`, `collectorDataAccessRoleArn`을 줍니다. 호출자에게 `continuum:AssociateCollector`와 해당 역할에 대한 `iam:PassRole`이 필요합니다. Continuum이 역할을 assume해 접근을 확인하고, 성공해야 연결됩니다. **[문서]**
4. **확인**: `aws continuum list-associated-collectors --environment-id <ID>`

다른 계정의 collector를 쓰려면 collector 계정에서 collector 리소스 정책으로 environment 계정에 `continuum:GetCollectorDataAccessAuthorization`을 허용해야 합니다. 같은 계정이면 필요 없습니다. **[문서]**

주의할 점 두 가지입니다. **[문서]**
- `associate-collector`는 environment에 저장된 data-access role을 **교체**합니다. collector를 여러 개 연결한다면 새 역할이 기존 collector도 모두 허용해야 합니다.
- `PutResourcePolicy`는 정책 전체를 덮어씁니다. 유지할 문장을 모두 포함해야 합니다.

### 11-4. 이 계정의 현재 상태 **[확인: 2026-12-18 조회]**

| 항목 | 값 |
|---|---|
| Collector | `01a271d79624755caf4577a93740206d` (`AWS_COLLECTOR`, `ACTIVE`, 2026-12-13 생성) |
| `cde-pilot` environment | collector **연결됨**. data-access role은 `ContinuumCollectorDataAccess-cde-pilot`이며 권한 정책은 위 collector 하나에 대한 `GetCollectorDataAccessAuthorization`만 허용합니다. 소스는 GitHub `kyopark2014/cde-pilot`입니다. |
| `agentic-work` environment (S3 소스) | collector **연결되지 않음** (`list-associated-collectors` 결과 비어 있음) |

따라서 12월 14일에 끝난 `agentic-work` 스캔(findings 32건, issues 32건)에는 AWS context가 **반영되지 않았습니다.** 그 결과의 심각도 차이(findings와 issues)는 AWS context 때문이 아닙니다.

`cde-pilot` 스캔은 12월 17일 생성 시점에 시작되어 조회 당시 `BUILDING`이었습니다. 결과를 아직 보지 않았으므로 context가 심각도에 어떻게 반영되는지는 확인하지 못했습니다.

### 11-5. 그 외 `context/`와의 차이

S3 소스의 `contextPrefix`(기본 `context/`)는 CLI 도움말이 "customer-authored context"라고 설명하는, **사람이 작성한 문서**를 두는 위치입니다. AWS Config 등에서 자동 수집하는 AWS context와는 다른 경로입니다. 이 계정의 `context/` 아래에는 올린 파일이 없습니다.

### 11-6. 비용과 주의사항

- collector는 AWS Config recorder를 만들어 인프라 변경을 기록하므로 Config 요금이 붙을 수 있습니다. 이 계정에서 Cost Explorer로 확인된 Continuum 요금은 `ContinuumInference` 한 항목뿐이었고, collector나 Config 요금이 얼마인지는 확인하지 못했습니다.
- collector는 계정의 IAM, 네트워크, 시크릿 목록 같은 구성 정보를 읽습니다. 값 자체가 아니라 메타데이터가 대상이지만, 수집 범위를 문서 목록으로 확인한 뒤 켜세요.
- collector는 리전 단위입니다. 코드가 실행되는 리전마다 필요합니다.

### 11-7. 이 프로젝트에서의 적용

`agentic-work`(S3 소스)에도 AWS context를 적용하려면 같은 collector를 연결하면 됩니다. data-access role은 environment 계정에서 `agentic-work` environment ARN을 신뢰하는 새 역할을 만들거나, 기존 역할의 신뢰 정책에 그 environment를 추가해야 합니다. 신뢰 정책의 `aws:SourceArn`이 environment 하나로 한정되므로 `cde-pilot`용 역할을 그대로 재사용할 수는 없습니다. 이 적용은 아직 실행하지 않았습니다.

## 12. 남은 확인 사항

- 스캔 결과 (2026-12-14 완료): 소스 553개 파일 대상, 약 30분 소요(BUILDING 약 12분 + SCANNING 약 18분), findings 32건(CRITICAL 11, HIGH 6, MEDIUM 13, LOW 2). 내용은 소스 코드 취약점 세부 정보라서 이 문서에 적지 않고 로컬 `findings.json`(git 제외)에 두었습니다. 이 findings들을 직접 검증하지는 않았습니다.
- 스캔 후 상태 변화 (2026-12-18 재조회 **[확인]**): 스캔 직후 `SUBMITTED`였던 findings 32건이 전부 `CONFIRMED`가 되었고, issues가 32건(CRITICAL 3, HIGH 9, MEDIUM 15, LOW 5) 생겨 전부 `COMPLETED`입니다. 심각도는 findings와 issues에서 분포가 다릅니다(검증 과정에서 조정되는 것으로 보이나 기준은 확인하지 못했습니다). 로컬 `findings.json`은 스캔 직후 시점의 스냅샷이라 이 변화가 반영되어 있지 않습니다.
- 패치: 버킷의 `continuum-patches/`에 생성된 객체는 없습니다. environment를 `patchCreationPolicy` 없이 만들었으므로 기본값(`DISABLED`)이라 패치가 생성되지 않은 것으로 보입니다. 이 부분은 설정을 바꿔 재현해 보지 않았습니다.
- 콘솔 environment 목록에서 `Continue setup`(침투 테스트 IAM 역할/도메인 설정 미완료) 경고가 표시됩니다. 코드 스캔 전용 environment라서 생기는 표시로 보이며 스캔에는 영향이 없었습니다.
- CLI `create-integration`이 401이 났던 정확한 원인. 2026-12-18에 존재하지 않는 버킷과 역할로 `--debug` 재현을 했더니 이번에는 401이 아니라 **HTTP 403 `AccessDeniedException`** 이 `The supplied IAM role could not be assumed...` 메시지와 함께 나왔습니다 (요청 ID `30d284db-660f-4db0-93ac-aa8681d05a7e`, `x-amz-apigw-id` `IjX_mH66PHcESQw=`, 리전 `us-west-2`). 7-2의 증상과 응답이 다르므로 그동안 서비스 쪽이 바뀌었을 수 있습니다. 다만 실제 버킷과 역할로는 재현하지 않았습니다. 그 호출은 성공하면 integration이 실제로 만들어지기 때문입니다. 이전 401의 요청 ID는 확보하지 못했습니다.
- 요금: Cost Explorer 기준 서비스 `AWS Continuum`, 사용 유형 `USW2-ContinuumInference`로 **2026-12-14 하루에 UnblendedCost 288.42 USD**(사용량 수치 28.84, 단위는 확인하지 못함)가 잡혔고 다른 날은 0입니다. 소스 553개 파일을 한 번 스캔한 비용으로 보입니다. Cost Explorer의 추정치이며 실제 청구서나 크레딧 적용 후 금액은 확인하지 못했습니다.
- 컨테이너 OS 패키지 취약점을 Continuum이 다루는지 여부 (이번 조사에서는 그런 입력 경로를 찾지 못함)
- GitHub: integration·`cde-pilot` environment·Collector 연결까지 완료. 스캔 결과(findings/issues)·AWS context가 심각도에 미치는 영향은 스캔 종료 후 확인 ([Github Integration & Test](#github-integration--test)).
- GitLab integration (미테스트)
- 침투 테스트와 supply chain 기능 (미테스트)

## 참고 링크

- 사용자 가이드: <https://docs.aws.amazon.com/continuum/latest/userguide/>
- Integrations: <https://docs.aws.amazon.com/continuum/latest/userguide/integrations.html>
- 코드 취약점 시작하기: <https://docs.aws.amazon.com/continuum/latest/userguide/cv-getting-started.html>
- IAM 정책 예시: <https://docs.aws.amazon.com/continuum/latest/userguide/security_iam_id-based-policy-examples.html>
- IAM 문제 해결: <https://docs.aws.amazon.com/continuum/latest/userguide/security_iam_troubleshoot.html>
