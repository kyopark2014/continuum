충분한 자료를 확인했습니다. AWS 공식 문서와 레퍼런스 아키텍처를 종합해서 설명드릴게요.

## AWS 3-Tier Architecture란?

애플리케이션을 **역할이 다른 3개의 계층(Tier)**으로 분리해서 설계하는 패턴입니다. 각 계층을 독립적으로 배치·확장·보안 설정할 수 있어서 가용성, 보안, 확장성이 모두 좋아집니다.

| 계층 | 역할 | 주요 AWS 서비스 | 배치 위치 |
|---|---|---|---|
| **Presentation (Web) Tier** | 사용자 요청 수신, 정적 콘텐츠 제공 | Route 53, CloudFront, ALB(인터넷 연결), EC2 Auto Scaling Group | Public Subnet |
| **Application (Logic) Tier** | 비즈니스 로직 처리, API 호출 | Internal ALB, EC2 Auto Scaling Group (또는 Lambda) | Private Subnet |
| **Data (Persistence) Tier** | 데이터 저장·관리 | RDS Multi-AZ, Aurora, S3, ElastiCache | Private Subnet (DB 전용) |

### 요청 흐름

```mermaid
flowchart TB
  U[사용자 / 인터넷] --> R53[Route 53]
  R53 --> CF[CloudFront]
  CF --> IGW[Internet Gateway]

  subgraph VPC["VPC (Multi-AZ)"]
    subgraph PublicSubnet["Public Subnet"]
      ALB1[External ALB]
    end
    subgraph PrivateApp["Private Subnet - App Tier"]
      ALB2[Internal ALB]
      ASG1[EC2 Auto Scaling Group<br/>Web/App Server]
    end
    subgraph PrivateData["Private Subnet - Data Tier"]
      RDS[(RDS Multi-AZ<br/>Primary)]
      RDSR[(Read Replica)]
    end
  end

  IGW --> ALB1
  ALB1 --> ASG1
  ASG1 --> ALB2
  ALB2 --> ASG1
  ASG1 --> RDS
  RDS -. 복제 .-> RDSR
  ASG1 --> S3[(S3<br/>정적 자산)]
```

### 각 계층 상세

**1) Presentation Tier (웹 계층)**
- 사용자와 처음 접촉하는 지점. 정적 콘텐츠(HTML/CSS/JS)는 CloudFront + S3로 캐싱, 동적 요청은 ALB가 받아 분산.
- AWS WAF, ACM(TLS 인증서)을 여기 배치해 외부 공격을 1차 방어.
- Auto Scaling Group으로 트래픽에 따라 EC2 인스턴스 수 자동 조절.

**2) Application Tier (애플리케이션 계층)**
- 실제 비즈니스 로직(주문 처리, 인증, API 등)을 수행.
- Private Subnet에 위치해 인터넷에서 직접 접근 불가 — 오직 웹 계층(또는 내부 ALB)을 통해서만 접근.
- EC2 Auto Scaling Group 또는 서버리스(API Gateway + Lambda)로 구현 가능.
- CPU, 큐 길이 등을 기준으로 스케일.

**3) Data Tier (데이터 계층)**
- 상태(state)를 유지하는 유일한 계층. RDS(Multi-AZ)로 고가용성 확보, Read Replica로 읽기 부하 분산.
- 가장 안쪽 Private Subnet에 배치하고 보안 그룹으로 앱 계층에서만 접근 허용.
- 캐싱이 필요하면 ElastiCache(Redis/Memcached) 추가.

### 핵심 설계 원칙
- **보안 격리**: 각 계층은 서로 다른 서브넷 + 보안 그룹으로 분리, 최소 권한 원칙(앞 계층에서만 다음 계층 접근 허용)
- **고가용성**: 최소 2개 이상의 가용영역(AZ)에 각 계층 분산 배치
- **독립적 확장**: 계층별로 트래픽 특성이 다르므로 각자 Auto Scaling 정책 적용
- **무상태(Stateless) 설계**: 웹/앱 계층은 상태를 갖지 않게 해서 수평 확장이 쉬움. 세션 정보는 ElastiCache나 DynamoDB로 외부화

### 서버리스 버전도 있음
AWS 공식 백서(Serverless Multi-Tier Architectures)에서는 같은 3-tier 개념을 서버리스로 구현한 패턴도 제시합니다:

```mermaid
flowchart LR
  A[CloudFront<br/>+ S3] -->|Presentation| B[API Gateway<br/>+ Lambda]
  B -->|Logic| C[(DynamoDB /<br/>Aurora Serverless)]
  A -.인증.-> D[Cognito]
```

이 경우 서버 관리 부담이 없고 비용도 사용량 기반이라, 트래픽이 가변적인 서비스에 적합합니다.

---
필요하시면 이 아키텍처를 Terraform/CloudFormation 코드나 AWS 공식 아이콘을 사용한 구성도(.drawio)로도 만들어 드릴 수 있어요. 말씀해 주세요!

### Reference
1. [Three-tier architecture overview](https://docs.aws.amazon.com/whitepapers/latest/serverless-multi-tier-architectures-api-gateway-lambda/introduction.html) — An overview of the three-tier architecture pattern and its implementation using Amazon API Gatewa...
2. [traditional web hosting architecture](https://docs.aws.amazon.com/whitepapers/latest/web-application-hosting-best-practices/an-overview-of-traditional-web-hosting.html) — A three-tier web application model separated into presentation, application, and persistence laye...
3. [three-tier web architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/architecture.html) — A modular architectural pattern used in AWS SRA consisting of web, application, and data tiers as...
4. [Oracle E-Business Suite three-tier architecture](https://docs.aws.amazon.com/whitepapers/latest/overview-oracle-e-business-suite/oracle-e-business-suite-components.html) — A three-tier deployment model for Oracle E-Business Suite consisting of client, application, and...
5. [serverless multi-tier web application architecture](https://docs.aws.amazon.com/whitepapers/latest/serverless-multi-tier-architectures-api-gateway-lambda/web-application.html) — An architectural pattern using CloudFront, API Gateway, Lambda, Cognito, and DynamoDB organized i...
6. [Aurora storage redundancy](https://docs.aws.amazon.com/solutions/multi-tenant-architectures-on-aws/index.html) — Amazon Aurora storage architecture that stores six copies of data across three Availability Zones...
7. [3-tier web application pattern](https://docs.aws.amazon.com/whitepapers/latest/establishing-your-cloud-foundation-on-aws/provision-deployable-architectures.html) — A standard cloud architecture pattern that places compute instances within appropriate public and...
8. [Reference architectures](https://docs.aws.amazon.com/whitepapers/latest/hybrid-architectures-to-address-personal-data-processing-requirements/reference-architectures.html) — Three levels of conceptual architectures addressing network, application, and data layer requirem...
9. [The Classic AWS Three-Tier Web Application Architecture: VPC, ALB, Auto Scaling and RDS Done Right — KloudVin](https://www.kloudvin.com/article/aws-three-tier-web-application-architecture) — On AWS the canonical mapping is Route 53 and CloudFront at the edge, an Application Load Balancer...
10. [Designing a Secure 3‑Tier Architecture on AWS | AWS Builder Center](https://builder.aws.com/content/3JhIMDBMUZE0fzYGjRJw3Ilx8eV/designing-a-secure-tier-architecture-on-aws) — # Designing a Secure 3‑Tier Architecture on AWS## The Full Architecture`Internet | Internet Gatew...
11. [AWS Three-Tier Web App Architecture Diagram | Diagrams.so](https://diagrams.so/d/aws-three-tier-web-application-architecture-lfuorA) — AWS Three-Tier Web Application Architecture: AWS architecture diagram
12. [Medium](https://medium.com/@minciso.cloud/building-a-highly-available-3-tier-web-application-on-aws-beginner-friendly-tutorial-a22571e3d1ef) — # Building a Highly Available 3-Tier Web Application on AWS: Beginner-Friendly Tutorial## Step 1:...
13. [🏗️ Building a 3-Tier Architecture with Terraform (ALB + EC2 + DB) — Part 9 - DEV Community](https://dev.to/ahkarswe/building-a-3-tier-architecture-with-terraform-alb-ec2-db-part-9-po1) — # 🏗️ What is 3-Tier Architecture?A 3-tier architecture separates your system into:
