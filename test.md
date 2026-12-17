# AWS 3 Tier Architecture

3 tier architecture는 애플리케이션을 **Presentation(웹) → Application(로직) → Data(DB)** 세 계층으로 나누는 패턴입니다. 계층마다 독립적으로 확장하고 보안을 적용하고 장애를 격리할 수 있습니다. AWS 공식 문서(Web Application Hosting 백서, Serverless Multi-tier 백서, Security Reference Architecture)도 이 패턴을 기본 구조로 씁니다.

## 1. 전체 구조 (전통적인 EC2 기반)

```mermaid
flowchart TB
  U[사용자] --> R53[Route 53]
  R53 --> CF[CloudFront + WAF]
  CF --> ALB[Public ALB<br/>Public Subnet]

  subgraph WEB[Web Tier - Public Subnet]
    ALB --> W1[EC2 Web/Nginx AZ-a]
    ALB --> W2[EC2 Web/Nginx AZ-c]
  end

  subgraph APP[App Tier - Private Subnet]
    IALB[Internal ALB]
    W1 --> IALB
    W2 --> IALB
    IALB --> A1[EC2 App AZ-a]
    IALB --> A2[EC2 App AZ-c]
  end

  subgraph DB[Data Tier - Isolated Private Subnet]
    A1 --> P[(RDS/Aurora Primary AZ-a)]
    A2 --> P
    P -.복제.-> S[(Standby/Replica AZ-c)]
    A1 --> C[(ElastiCache)]
    A2 --> C
  end
```

## 2. 계층별 역할과 AWS 서비스

| 계층 | 역할 | 주요 AWS 서비스 | 배치 |
|---|---|---|---|
| **Presentation (Web)** | 사용자 요청 수신, 정적 콘텐츠 제공, UI | Route 53, CloudFront, WAF, ALB, S3(정적 호스팅), EC2/ECS | Public Subnet |
| **Application (Logic)** | 비즈니스 로직, API 처리, 인증 | EC2 Auto Scaling, ECS/EKS(Fargate), Lambda, Internal ALB | Private Subnet |
| **Data (DB)** | 영속 데이터 저장, 캐싱 | RDS, Aurora, DynamoDB, ElastiCache, S3 | Private(Isolated) Subnet |

## 3. 네트워크 설계 (VPC)

```mermaid
flowchart TB
  subgraph VPC[VPC 10.0.0.0/16]
    IGW[Internet Gateway]
    subgraph AZa[AZ-a]
      PUBa[Public 10.0.1.0/24<br/>ALB, NAT GW]
      APPa[Private-App 10.0.11.0/24]
      DBa[Private-DB 10.0.21.0/24]
    end
    subgraph AZc[AZ-c]
      PUBc[Public 10.0.2.0/24<br/>ALB, NAT GW]
      APPc[Private-App 10.0.12.0/24]
      DBc[Private-DB 10.0.22.0/24]
    end
    IGW --> PUBa
    IGW --> PUBc
    PUBa -->|NAT| APPa
    PUBc -->|NAT| APPc
  end
```

- 서브넷은 **AZ 2개 이상 × 3계층 = 6개 이상**으로 나눕니다.
- Public Subnet은 Internet Gateway로 라우팅합니다. ALB와 NAT Gateway만 둡니다.
- App Subnet은 NAT Gateway를 통해서만 외부로 나갑니다. 패치나 외부 API 호출용입니다.
- DB Subnet은 인터넷 경로를 아예 두지 않습니다.

## 4. Security Group 체인 (핵심 보안 포인트)

각 계층은 **바로 앞 계층의 Security Group에서 오는 트래픽만** 허용합니다. IP 대역 대신 SG를 참조하는 방식입니다.

| 대상 SG | Inbound 허용 | 소스 |
|---|---|---|
| ALB-SG | 443 | 0.0.0.0/0 (또는 CloudFront prefix list) |
| Web-SG | 80/443 | ALB-SG |
| Internal-ALB-SG | 80/443 | Web-SG |
| App-SG | 8080 | Internal-ALB-SG |
| DB-SG | 3306/5432 | App-SG |

이렇게 하면 인터넷에서 DB로 가는 경로가 구조적으로 없어집니다.

## 5. 고가용성(HA)과 확장성

| 요소 | 방법 |
|---|---|
| 다중 AZ | ALB, Auto Scaling Group, RDS Multi-AZ를 2개 이상 AZ에 걸쳐 배치 |
| Web/App 확장 | Auto Scaling Group(CPU, 요청 수 기반 정책), 또는 ECS Service Auto Scaling |
| DB 읽기 확장 | Aurora Reader/Read Replica, ElastiCache로 읽기 부하 분산 |
| DB 장애 대응 | RDS Multi-AZ나 Aurora 자동 Failover |
| 정적 콘텐츠 | S3 + CloudFront로 Web 계층 부하 감소 |
| 세션 관리 | Stateless로 설계. 세션은 ElastiCache나 DynamoDB에 저장 |

## 6. 구현 예시 (Terraform 일부)

```hcl
# DB 계층: App SG에서 오는 트래픽만 허용
resource "aws_security_group" "db" {
  name   = "db-sg"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}

# App 계층: Auto Scaling Group (Private Subnet)
resource "aws_autoscaling_group" "app" {
  min_size            = 2
  max_size            = 6
  vpc_zone_identifier = [aws_subnet.app_a.id, aws_subnet.app_c.id]
  target_group_arns   = [aws_lb_target_group.app.arn]

  launch_template {
    id      = aws_launch_template.app.id
    version = "$Latest"
  }
}

# Data 계층: Multi-AZ RDS
resource "aws_db_instance" "main" {
  engine               = "postgres"
  instance_class       = "db.m6g.large"
  multi_az             = true
  db_subnet_group_name = aws_db_subnet_group.db.name
  vpc_security_group_ids = [aws_security_group.db.id]
  storage_encrypted    = true
}
```

## 7. 서버리스 3 Tier (현대적 대안)

서버 관리를 없애고 싶다면 AWS 공식 백서에서도 다루는 서버리스 구성이 있습니다.

```mermaid
flowchart LR
  U[사용자] --> CF[CloudFront]
  CF --> S3[S3<br/>정적 웹 - Presentation]
  U --> APIGW[API Gateway<br/>+ Cognito 인증]
  APIGW --> L[Lambda<br/>Logic Tier]
  L --> DDB[(DynamoDB / Aurora Serverless<br/>Data Tier)]
```

| 비교 | EC2 기반 | 컨테이너(ECS/EKS) | 서버리스 |
|---|---|---|---|
| 운영 부담 | 높음 (OS 패치, 스케일링) | 중간 | 낮음 |
| 확장 | ASG (분 단위) | Service Auto Scaling | 자동 (초 단위) |
| 비용 모델 | 인스턴스 시간 | 태스크/노드 시간 | 요청·실행 시간 |
| 적합한 경우 | 레거시 이전(리프트 앤 시프트) | 마이크로서비스 | 변동이 큰 트래픽, 빠른 개발 |

## 8. 설계 시 체크리스트

- **보안**: WAF, Shield, SG 체인, DB 암호화(KMS), Secrets Manager로 자격 증명 관리, VPC Endpoint로 S3와 DynamoDB 접근
- **비용**: NAT Gateway는 AZ별 요금과 데이터 처리 요금이 큽니다. VPC Endpoint로 트래픽을 줄이면 절감됩니다. Savings Plans/RI와 Aurora Serverless v2도 검토해 보세요.
- **운영**: CloudWatch, X-Ray로 모니터링하고 CloudFormation/CDK/Terraform으로 IaC를 구성합니다. 백업은 AWS Backup으로 합니다.
- **성능**: CloudFront 캐싱, ElastiCache, RDS Proxy(Lambda 환경에서 커넥션 폭증 방지)

## 참고 문서
- [Web Application Hosting Best Practices (three-tier model)](https://docs.aws.amazon.com/whitepapers/latest/web-application-hosting-best-practices/an-overview-of-traditional-web-hosting.html)
- [Serverless Multi-Tier Architectures with API Gateway and Lambda](https://docs.aws.amazon.com/whitepapers/latest/serverless-multi-tier-architectures-api-gateway-lambda/introduction.html)
- [AWS Security Reference Architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/architecture.html)

원하시면 다음 작업도 해 드릴게요.
- AWS 공식 아이콘을 쓴 구성도 (architecture-drawer)
- 발표용 슬라이드 (pptx)
- vault 노트 정리
- CDK나 CloudFormation 전체 템플릿

### Reference
1. [three-tier web application model](https://docs.aws.amazon.com/whitepapers/latest/web-application-hosting-best-practices/an-overview-of-traditional-web-hosting.html) — An architectural pattern that separates a web application into presentation, application, and per...
2. [serverless multi-tier web application architecture](https://docs.aws.amazon.com/whitepapers/latest/serverless-multi-tier-architectures-api-gateway-lambda/web-application.html) — An architectural pattern using CloudFront, API Gateway, Lambda, Cognito, and DynamoDB organized i...
3. [Three-tier architecture overview](https://docs.aws.amazon.com/whitepapers/latest/serverless-multi-tier-architectures-api-gateway-lambda/introduction.html) — An overview of the three-tier architecture pattern and its implementation using Amazon API Gatewa...
4. [three-tier web architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/architecture.html) — A modular architectural pattern used in AWS SRA consisting of web, application, and data tiers as...
5. [CloudFront edge caching](https://docs.aws.amazon.com/solutions/building-a-containerized-and-scalable-web-application-on-aws/index.html) — Amazon CloudFront capability that serves requests from the edge location closest to the requester...
