class ApplicationRecord < ActiveRecord::Base
  primary_abstract_class

  # an address (an IPAddr, as Rails reads inet and cidr columns) as a CIDR
  # string, with its prefix: 10.10.0.3/32, 192.168.50.0/24
  def self.cidr(ip) = ip && "#{ip}/#{ip.prefix}"
end
