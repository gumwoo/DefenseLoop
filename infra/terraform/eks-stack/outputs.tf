output "cluster_name" {
  description = "kubectl의 컨텍스트를 만들 때 쓴다."
  value       = aws_eks_cluster.main.name
}

output "gpu_nodes" {
  description = "지금 켜 둔 GPU 노드 수. 0이 아니면 시간당 요금이 나가고 있다."
  value       = "${var.gpu_instance_type} ${var.gpu_node_count}대"
}
